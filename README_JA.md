[English](README.md) | 日本語

# Claude Managed Agents for Amazon Bedrock: セキュリティエージェントのサンプル

> [!NOTE]
> 個人で作成したサンプルです。AWS が提供・サポートする配布物ではありません。実施した確認とその範囲は [検証記録](docs/VERIFICATION.md) を参照してください。

Claude Managed Agents for Amazon Bedrock を使って、小さな Python アプリケーションを調査するサンプルです。調査用のセッションがコードを読み、脆弱性の候補を挙げます。候補ごとに別の検証用セッションを作り、コードの再確認と、範囲を限定した再現を試みます。ローカルの Python コントローラーが結果を検査し、JSON と Markdown のレポートを保存します。

ツールの実行環境には Amazon Bedrock AgentCore Runtime V2 を使います。Runtime は NAT / IGW への経路を持たない VPC 内で動き、S3 から自作のレビュー用スキルと対象コードを読み取り専用でマウントします。CloudFormation でネットワーク、IAM ロール、ECR リポジトリ、S3 バケットを準備し、イメージ登録後に Runtime を作成します。

検証用コードには SQL インジェクションとパストラバーサル、それぞれの安全側の比較実装を含めています。合成データ、メモリ内の SQLite、一時ファイルを使い、Web サーバーは起動しません。スキルと制御コードはサンプル用に作成したもので、Claude Security プラグインの導入は不要です。

## 概要とアーキテクチャ

```mermaid
flowchart LR
    CLI["ローカルのコントローラー<br/>呼び出し元 IAM ロール"] -->|"SigV4: セッション / イベント操作"| CMA["Amazon Bedrock<br/>Claude のループと会話履歴"]
    CMA -->|"セッションロール: 実行環境を起動"| RT
    subgraph VPC["利用者の VPC: 隔離サブネット、NAT / IGW への経路なし"]
        RT["AgentCore Runtime V2<br/>tool runner + Python<br/>ツールは UID 65534"] -->|"外向き TLS 接続"| BE["Bedrock<br/>インターフェイスエンドポイント"]
        RT -->|"読み取り専用 /mnt/skills"| S3EP["S3 ゲートウェイエンドポイント"]
        AUX["ECR API / ECR DKR / Logs / STS<br/>インターフェイスエンドポイント"]
    end
    BE --> CMA
    S3EP --> SOURCE["S3 ソースバケット<br/>スキル + 対象コード"]
    CLI -->|"構築担当者が入力を配置"| SOURCE
    CLI -->|"検査済みのレポート"| RESULT["S3 結果バケット"]
```

調査と検証には、それぞれ別の会話とツール実行環境を使います。コントローラーが検証の並列数を制限し、受理されたユーザーメッセージとイベントを対応付け、後片付けに必要なリソース ID を記録します。モデルの判定とツールの実行記録は、人が確認するための根拠です。別のセッションを使うこと自体が、検証の正しさを保証するわけではありません。

コントローラーは `anthropic[bedrock]==2.16.0` の `AnthropicBedrock` を使い、エージェントとセッションの作成、指示の送信、イベントの受信を行います。AWS リクエストの署名とイベントの読み取りは SDK が担当します。処理の期限、終了条件、レポートの検査はアプリケーションが担当し、SDK の自動再送は `max_retries=0` で無効にしています。

| 役割 | 実装 |
|---|---|
| モデルとツールをつなぐループ、会話履歴。 | Claude Managed Agents for Amazon Bedrock が管理します。 |
| シェル・ファイルツールの実行。 | Runtime V2 コンテナ内の公式 tool runner が担当します。 |
| ソースの読み取り。 | `s3_mount` のスキルを `/mnt/skills` にマウントします。対象コードは `/mnt/skills/repository` です。 |
| 通信とデータアクセスの制限。 | 隔離ルートテーブル、各サービスのエンドポイント、HTTPS の外向き通信、読み取り元のエンドポイントを指定した S3 バケットポリシーを使います。 |
| 調査と検証。 | 自作のスキルと、候補ごとに作る検証用セッションで実装します。 |
| 結果の検査と保存。 | コントローラーがスキーマ、ソースの位置・ハッシュ、イベントの根拠を検査し、ローカルと任意で S3 に保存します。 |

ツールが読んだファイルの内容はモデルへ渡ります。「閉域」はツール実行環境の通信経路を指し、調査したテキストがコンテナ内だけに残るという意味ではありません。Gateway は業務 API に接続する際の拡張先として位置付け、このコード調査だけのサンプルには配置していません。

## ディレクトリ構成

```text
.
├── infra/                 事前準備と Runtime の CloudFormation テンプレート
├── container/             COPY のみの Dockerfile、Mountpoint / FUSE の固定入力
├── scripts/               準備、ビルド、デプロイ、入力配置、通信確認、後片付け
├── agents/                自作の調査・検証プロンプトと security-review スキル
├── fixtures/repository/   脆弱性と安全側の比較実装を含む service.py
├── schemas/               候補、検証、最終レポートの JSON Schema
├── src/cma_security/      AnthropicBedrock SDK、セッション制御、検査、CLI
├── tests/                 ローカル回帰テスト。エージェントには配置しない
├── docs/                  検証範囲と出典
└── local/, results/       非公開のビルド入力と実行記録 (Git 管理外)
```

## 前提条件

- Python 3.11 以降、AWS CLI v2、Buildx を含む Docker、FUSE パッケージの展開に使う `ar` が必要です。
- IAM ロールの一時認証情報を取得できる AWS プロファイルを使います。CMA は IAM ユーザー・root の認証情報を受け付けません。Anthropic API キーは使いません。
- Runtime V2 が利用できるリージョン・二つの Availability Zone ID と、使用する Claude 推論プロファイルへのアクセスが必要です。以下では `us-west-2`、`usw2-az1`、`usw2-az2` を使います。
- 構築担当者には CloudFormation、VPC・エンドポイント、IAM とロールの委任、S3、ECR、AgentCore Runtime の権限が必要です。生成する呼び出し元ポリシーはコントローラー実行用で、環境構築の権限は含みません。
- 公式の Linux ARM64 tool runner 配布物を、その利用条件に従って取得してください。

最新の [プレビューの利用条件・制約](https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock-limitations.html) と [料金](https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock.html#claude-managed-agents-bedrock-charges) は User Guide を参照してください。AWS リソースの作成やモデルの実行には料金が発生します。

## 環境設定

すべてのコマンドを、このリポジトリのルートで実行します。複数の環境を作る場合は、スタック名と Runtime 名を環境ごとに変えてください。

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[test]'

export AWS_PROFILE="<deployment-role-profile>"
export AWS_REGION="us-west-2"
export STACK="cma-security-sample"
mkdir -p local results
aws sts get-caller-identity
```

## Step 1: 事前準備用のリソースを作成する

```bash
scripts/deploy.sh foundation \
  --stack "$STACK" --region "$AWS_REGION" \
  --runtime-name cma_security_review \
  --zone-a usw2-az1 --zone-b usw2-az2 \
  --model-id us.anthropic.claude-sonnet-5-5 \
  --output local/stack-outputs.json
```

二つの隔離サブネット、Bedrock / ECR / Logs / STS のインターフェイスエンドポイント、S3 のゲートウェイエンドポイント、ソース・結果バケット、タグを上書きできない ECR リポジトリ、Runtime・セッションのロール、既存ロールへ付与できる呼び出し元ポリシーを作ります。イメージが存在しない段階では Runtime を作成しません。

Runtime ロールは、ソースバケットの `skills/*` を読み、CMA へ接続します。結果バケットへの書き込み、IAM やネットワークの変更は許可しません。ソースバケットは、管理者であっても指定の S3 エンドポイント外からの `GetObject` を拒否します。権限を持つ構築担当者のアップロードと後片付けは可能です。

## Step 2: tool runner のイメージを準備・ビルドする

インターネットへ接続できる準備用ホストで、[公式 tool runner ZIP](https://docs.aws.amazon.com/bedrock/latest/userguide/samples/claude-managed-agents-tool-runner.zip) を取得し、`local/tool-runner/` に展開します。`LICENSE`、`NOTICE`、`THIRD-PARTY-NOTICES` を残してください。以下は ARM64 バイナリを `local/tool-runner/bin/cma-tool-runner-linux-arm64` に置いた例です。ZIP 内に親ディレクトリがある場合は、指定先を合わせます。

```bash
python scripts/prepare-mountpoint.py --output local/mountpoint

scripts/stage-assets.sh \
  --runner-dir local/tool-runner \
  --runner-sha256 "$(shasum -a 256 local/tool-runner/bin/cma-tool-runner-linux-arm64 | cut -d ' ' -f 1)" \
  --mount-s3 local/mountpoint/mount-s3 \
  --mount-s3-sha256 "$(shasum -a 256 local/mountpoint/mount-s3 | cut -d ' ' -f 1)" \
  --libfuse local/mountpoint/libfuse.so.2 \
  --libfuse-sha256 "$(shasum -a 256 local/mountpoint/libfuse.so.2 | cut -d ' ' -f 1)" \
  --mount-licenses local/mountpoint/licenses \
  --base-image public.ecr.aws/docker/library/python:3.12.16-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df \
  --output local/image-assets

scripts/build-image.sh --assets local/image-assets --tag cma-security-review:local
```

`prepare-mountpoint.py` は、固定したアーカイブのチェックサムを検証します。上記のバイナリのハッシュ値は、手元で取得した入力を記録するものです。tool runner 配布物の署名を独立に検証したことにはなりません。準備処理では ELF のアーキテクチャを検査し、ライセンス類とベースイメージを保存して、チェックサム付きの一覧を作ります。

閉域のビルドホストを使う場合は、`local/image-assets` 全体を承認済みのアーティファクト転送経路で渡し、`build-image.sh` だけを実行します。準備時に指定する Python ベースイメージは、固定した digest のままプライベート ECR へミラーする構成にもできます。最終 Dockerfile は `COPY` のみで、`apt`、`pip`、GitHub からの取得、AWS 認証情報を渡すコマンドを実行しません。現在の Docker コンテキストに対応する `docker` ドライバーを選び、`--network=none` のスモークテストを行います。ビルダー名が異なる場合は `--builder NAME` を指定してください。準備済みの資材にはライセンス付きバイナリが含まれるため、Git へコミット・公開しないでください。

FUSE のマウントを行う親プロセスは root で起動し、モデルが呼び出すツールは `--tool-user=65534:65534` で非 root ユーザーへ切り替えます。bash はそのユーザーと Runtime ロールが持つ権限で動きます。プロンプトはコマンド実行を強制的に制限する仕組みではありません。

## Step 3: イメージを登録して Runtime V2 を作成する

```bash
scripts/deploy.sh runtime \
  --stack "$STACK" --region "$AWS_REGION" \
  --image cma-security-review:local \
  --output local/stack-outputs.json

scripts/upload-inputs.sh \
  --stack "$STACK" --region "$AWS_REGION" \
  --skills agents --repository fixtures/repository \
  --output local/upload-manifest.json
```

ローカルイメージを事前準備用スタックの ECR へ push し、その digest と `PlatformVersion: V2` を使って `"$STACK-runtime"` スタックを作ります。イメージを登録済みの場合は `--image-uri <repository-uri>@sha256:<digest>` を指定できます。

入力配置では、スキルを `skills/security-review/SKILL.md`、対象コードを `skills/repository/service.py` にアップロードします。講師用の確認処理とテストはローカルに残します。レビュー中は、手元のソースと S3 のオブジェクトを変更しないでください。

## Step 4: セキュリティレビューを実行する

`local/stack-outputs.json` の `CallerPolicyArn` を、コントローラーのプロファイルが使う IAM ロールへ付与します。IAM の管理者として一度実行してください。

```bash
aws iam attach-role-policy \
  --role-name "<controller-role-name>" \
  --policy-arn "$(python -c 'import json; print(json.load(open("local/stack-outputs.json"))["CallerPolicyArn"])')"

export AWS_PROFILE="<controller-role-profile>"
cma-security run \
  --region "$AWS_REGION" \
  --foundation-stack "$STACK" --runtime-stack "$STACK-runtime" \
  --max-workers 2 --max-findings 4 \
  --output-dir results/review-001 --upload-results
```

モデルは、`--model` を指定しなければ事前準備用スタックの `ModelId` を使います。変更する場合は IAM 側にも対応する権限が必要です。`--output-dir` には新しいディレクトリを指定します。ローカル保存だけにする場合は `--upload-results` を外してください。

| 出力 | 確認する内容 |
|---|---|
| `report.json` / `report.md`。 | 指摘したソースの位置、ハッシュ、到達条件、想定する影響、検証結果、未確認事項です。 |
| `state.json`。 | 設定、返されたエージェント・セッション ID、作成・送信の結果です。復旧と後片付けに使うため保持します。 |
| `<session-id>.events.jsonl`。 | 実際のツール呼び出しと結果を確認するサービスイベントです。対象コードが含まれる非公開データとして扱います。 |
| `upload.json`。 | 任意のレポート転送の結果です。S3 の `reports/<run-id>/` には JSON と Markdown のレポートだけを保存します。 |

`run_status` は `completed`、`partial`、`failed` です。終了コード `0` はワークフローの完了を表し、対象コードが安全であるという判定ではありません。各指摘には `supported_by_agent`、`refuted_by_agent`、`inconclusive`、`verification_failed` の状態を付けます。教材には二つの脆弱性の種類を用意していますが、CMA が返す指摘数や文章は一定ではありません。

決定的な講師用チェックは、別のコマンドで実行します。

```bash
cma-security offline --output-dir results/instructor-001
python -m pytest
```

安全側の比較実装を含む六つのローカル確認を行います。このコマンドは CMA を呼び出さず、エージェントの検出結果を模擬するものでもありません。

## 閉域の通信経路を確認する

構築担当者のプロファイルで、読み取り専用の設定確認を実行します。

```bash
AWS_PROFILE="<deployment-role-profile>" python scripts/network-check.py \
  --stack "$STACK" --region "$AWS_REGION" \
  --probe-key skills/security-review/SKILL.md \
  > results/network-control-plane.json
```

ルート、エンドポイントの配置、S3 の読み取り制限を確認します。出力の `runtime_probe_argv` は、セッション内の bash ツールで実行する二段階目の確認コマンドです。TLS の接続先とエンドポイント ENI の一致、非 root の UID、読み取り専用の FUSE マウント、外部接続の失敗を調べます。上のコマンドだけで二段階目まで自動実行したり、実 Runtime の動作を検証済みにしたりはしません。

S3 はゲートウェイエンドポイントを使うため、DNS が公開 IP アドレスを返す場合があります。S3 はルートとバケットポリシーで確認し、インターフェイスエンドポイント向けのプライベート IP 検査をそのまま適用しません。

## 再利用・復旧・後片付け

環境を再利用する場合は、スタックとイメージを残し、新しい結果ディレクトリでレビューを実行します。失敗した実行の state とイベントを保持してください。作成とメッセージ送信は自動で再実行しません。タイムアウトはローカルの待機を止めますが、リモートの処理が続く場合があるため、代わりの実行を始める前に確認します。

まず、実行記録にある CMA の ID だけを対象に、後片付けの計画を表示します。

```bash
cma-security cleanup --state results/review-001/state.json
cma-security cleanup --state results/review-001/state.json --execute
```

実行中のセッションは `--interrupt-running` を付けない限り処理を拒否します。作成結果が不明な操作は別途確認が必要です。ID を受信できなかったリソースは自動削除できません。インフラを削除する前に、各実行についてこの処理を行ってください。

構築担当者のプロファイルに戻し、インフラの対象一覧を作成してから明示的に削除します。

```bash
export AWS_PROFILE="<deployment-role-profile>"
scripts/cleanup.sh --stack "$STACK" --region "$AWS_REGION" \
  --inventory local/cleanup-plan.json
# バケット、イメージリポジトリ、ポリシーの付与先を含む対象一覧を確認します。
scripts/cleanup.sh --stack "$STACK" --region "$AWS_REGION" \
  --inventory local/cleanup-plan.json --execute --confirm-stack "$STACK"
```

選択した Runtime・事前準備用スタックのリソースと、保持されたサンプル用バケット・リポジトリを削除します。オブジェクトの全バージョン、レポート、イメージも対象です。記録したロールから生成済みの呼び出し元ポリシーを外しますが、既存のコントローラーロール自体は削除しません。必要なレポートを先に保存してください。

削除が中断した場合は、保存した対象一覧を確認し、残っている対象の削除を再開します。追加されたオブジェクト・イメージ・ポリシー付与先は拒否します。承認した対象範囲を変更する場合は、別ファイルに新しい一覧を生成して確認してください。

```bash
scripts/cleanup.sh --stack "$STACK" --region "$AWS_REGION" \
  --inventory local/cleanup-plan.json --execute --confirm-stack "$STACK" --resume

# 追加データで計画の見直しが必要な場合だけ、新しい一覧を生成・確認してから実行します。
scripts/cleanup.sh --stack "$STACK" --region "$AWS_REGION" \
  --inventory local/cleanup-plan-updated.json --refresh-from local/cleanup-plan.json
scripts/cleanup.sh --stack "$STACK" --region "$AWS_REGION" \
  --inventory local/cleanup-plan-updated.json --execute --confirm-stack "$STACK"
```

## 検証と出典

2026 年 12 月 10 日に `us-west-2` で本サンプルをデプロイし、`AnthropicBedrock` 2.16.0 を使うエンドツーエンドの実行を確認しました。同梱した SQL インジェクションとパストラバーサルの教材を調査し、それぞれ別のセッションで検証して、JSON と Markdown のレポートを S3 へ保存しました。保存内容の一致、エンドポイント経由の通信、読み取り専用の S3 マウントも確認しています。条件・確認方法・検証範囲は [検証記録](docs/VERIFICATION.md) を参照してください。

自作のリポジトリコードには [MIT License](LICENSE) を適用します。別途取得する tool runner とイメージの依存物には、それぞれのライセンスが適用されます。[出典と外部入力](docs/SOURCES.md) を参照してください。
