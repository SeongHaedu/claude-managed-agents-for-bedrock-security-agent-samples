[English](README.md) | 日本語

# Claude Managed Agents for Amazon Bedrock: セキュリティエージェントのサンプル

小さな Python アプリケーションを調査し、候補ごとの検証セッションを経て JSON・Markdown のレポートを保存します。`AnthropicBedrock` 2.16.0、AgentCore Runtime V2、読み取り専用の S3 スキルを使います。

> [!NOTE]
> 個人で作成したサンプルで、AWS のサポート対象ではありません。自作の指示・スキルを使い、Claude Security プラグインの導入は不要です。

## コードレビューの流れ

![調査セッション、候補ごとの検証、アプリケーションによる結果の検査・保存](docs/images/example-security-scan.png)

図は設計例です。本サンプルでは、図中のカスタムツールによる結果送信を、エージェントの JSON 応答の読み取りで実装しています。

| 構成要素 | 役割 |
|---|---|
| CMA for Bedrock | モデル・ツールのループと会話履歴の管理 |
| AgentCore Runtime V2 | 調査・検証ごとのツール実行環境。IAM ロールと入力へのアクセスは共通 |
| ローカルのコントローラー | 並列数・期限・メッセージとイベントの対応、スキーマ・ソース・実行記録の照合、ID とレポートの保存 |

教材は SQL インジェクションとパストラバーサル、安全側の比較実装です。合成データ、メモリ内の SQLite、一時ファイルを使い、Web サーバーは起動しません。指摘の最終判断は人が行います。

## ツール実行環境の閉域化

![AgentCore Runtime の VPC 接続、AWS サービスのエンドポイントと、拡張先の MCP 経路を含む閉域構成](docs/images/aws-building-blocks.png)

図は拡張先を含む構成例です。MCP 経路 (AgentCore Gateway・AgentCore Policy・VPC Lattice)、RDS、Secrets Manager、X-Ray は本サンプルの構築対象外です。

サブネットには NAT / IGW への経路を設けず、AWS サービスへエンドポイント経由で接続します。S3 の `skills/*` を `/mnt/skills` へ読み取り専用でマウントします。読み取った内容はモデルへ渡るため、レポートやログも管理対象です。

<details>
<summary>サンプルのネットワーク図</summary>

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

</details>

<details>
<summary>ディレクトリ構成</summary>

```text
.
├── infra/                 事前準備と Runtime の CloudFormation テンプレート
├── container/             S3 取得段階を持つ Dockerfile、Mountpoint / FUSE の固定入力
├── scripts/               準備、ビルド、デプロイ、入力配置、通信確認、後片付け
├── agents/                自作の調査・検証プロンプトと security-review スキル
├── fixtures/repository/   脆弱性と安全側の比較実装を含む service.py
├── schemas/               候補、検証、最終レポートの JSON Schema
├── src/cma_security/      AnthropicBedrock SDK、セッション制御、検査、CLI
├── tests/                 ローカル回帰テスト。エージェントには配置しない
├── docs/                  出典とスライド画像
└── local/, results/       非公開のビルド入力と実行記録 (Git 管理外)
```

</details>

## 前提条件

| 項目 | 必要なもの |
|---|---|
| ローカル環境 | Python 3.11 以降、AWS CLI v2、Docker Buildx、`ar` |
| 認証情報 | IAM ロールのプロファイル。CMA は IAM ユーザー・root を受け付けず、Anthropic API キーも不要 |
| AWS の利用条件 | AgentCore Runtime V2 対応のリージョン・AZ と、Claude 推論プロファイルへのアクセス |
| 構築担当者の権限 | CloudFormation、VPC・エンドポイント、IAM・PassRole、S3、ECR、AgentCore Runtime、ビルド資材用ロールへの `sts:AssumeRole` |
| イメージ資材 | 利用条件に従って取得した公式 Linux ARM64 tool runner |

プレビューの提供範囲・制約・料金は [User Guide](https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock.html) を参照してください。

## 環境設定

リポジトリのルートで実行します。スタック名と AgentCore Runtime 名は環境ごとに変えてください。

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

## Step 1: 事前準備用リソースの作成

```bash
scripts/deploy.sh foundation \
  --stack "$STACK" --region "$AWS_REGION" \
  --runtime-name cma_security_review \
  --zone-a usw2-az1 --zone-b usw2-az2 \
  --model-id us.anthropic.claude-sonnet-5-5 \
  --output local/stack-outputs.json
```

CloudFormation で VPC・サブネット・エンドポイント、入力・結果バケット、タグを上書きできない ECR リポジトリ、セッション・tool runner ロール、付与用の呼び出し元ポリシーを作ります。ビルド資材専用バケットと読み取り専用ロールを `BuildAssetsBucketName`・`BuildAssetsRoleArn` として出力します。AgentCore Runtime の作成は Step 3 です。

tool runner ロールは `skills/*` の読み取りと CMA への接続に使い、レポートの書き込みや IAM・ネットワークの変更は許可しません。指定の S3 エンドポイント外からの読み取りは管理者も拒否されます。権限を持つ構築担当者のアップロードと後片付けは可能です。

## Step 2: tool runner イメージの準備・ビルド

インターネット接続のある準備用ホストで [公式 ZIP](https://docs.aws.amazon.com/bedrock/latest/userguide/samples/claude-managed-agents-tool-runner.zip) を `local/tool-runner/` に展開し、`LICENSE`・`NOTICE`・`THIRD-PARTY-NOTICES` を残します。ZIP に親フォルダーがある場合は、以下のパスを合わせてください。

```bash
python scripts/prepare-mountpoint.py --output local/mountpoint

scripts/stage-assets.sh \
  --stack "$STACK" --region "$AWS_REGION" \
  --runner-dir local/tool-runner \
  --runner-sha256 "$(shasum -a 256 local/tool-runner/bin/cma-tool-runner-linux-arm64 | cut -d ' ' -f 1)" \
  --mount-s3 local/mountpoint/mount-s3 \
  --mount-s3-sha256 "$(shasum -a 256 local/mountpoint/mount-s3 | cut -d ' ' -f 1)" \
  --libfuse local/mountpoint/libfuse.so.2 \
  --libfuse-sha256 "$(shasum -a 256 local/mountpoint/libfuse.so.2 | cut -d ' ' -f 1)" \
  --mount-licenses local/mountpoint/licenses \
  --base-image python:3.12.16-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df \
  --fetch-image amazon/aws-cli:2.36.40@sha256:b6aeb95d19d7f5a8cae4eb814cb16739b6b2a4f2f46f427ada6a8c9a20d9881d \
  --output local/image-assets

scripts/build-image.sh --assets local/image-assets --tag cma-security-review:local
```

| 段階 | 要点 |
|---|---|
| オンライン準備 | ハッシュ・ARM64 ELF を検査し、許可したバイナリ・通知文書・`network-check.py` だけを tar にして専用 S3 バケットへ配置。両ベースイメージをプライベート ECR へミラーし digest で固定 |
| ビルド | S3 取得・SHA-256 照合 → `--network=none` で Python による展開 → 最終イメージへ COPY。ビルドコンテキストは Dockerfile だけ |
| 接続要件 | ホストは CloudFormation・ECR・STS、ビルダーは許可された ECR・S3 エンドポイントへ接続。同じ版のサンプルと `local/image-assets` 全体を保持し、必要に応じて `--builder NAME` を指定 |
| 実行 | root の親プロセスが FUSE をマウントし、モデルのツールは UID/GID `65534:65534` と tool runner ロールで動作 |

ホストがレジストリ認証と `sts:AssumeRole` を行います。S3 取得段階へ渡す BuildKit secret は、`build-inputs/*` の `s3:GetObject` だけを許可した `BuildAssetsRoleArn` の短期認証情報です。構築担当者の認証情報はホストに残します。

手元で計算した tool runner のハッシュは、配布物の署名検証ではありません。ライセンス付き資材は非公開で管理します。S3・ECR を使うビルド手順は [資材・ライセンス](container/THIRD_PARTY.md) を参照してください。

## Step 3: AgentCore Runtime の作成と入力配置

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

ECR のイメージを digest で指定し、`PlatformVersion: V2` の `"$STACK-runtime"` を作ります。登録済みのイメージには `--image-uri <repository-uri>@sha256:<digest>` を使えます。

`skills/security-review/SKILL.md` と `skills/repository/service.py` を配置します。講師用テストはローカルに残します。レビュー中はローカルのソースと S3 の入力を変更しないでください。

## Step 4: レビューの実行

IAM 管理者として、生成された `CallerPolicyArn` をコントローラーロールへ一度付与し、プロファイルを切り替えます。このポリシーはレビュー実行用で、インフラ構築の権限は含みません。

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

| オプション | 動作 |
|---|---|
| `--model` | 事前準備用スタックの `ModelId` を上書き。対応する IAM 権限も必要 |
| `--output-dir` | 実行ごとに新しいディレクトリを指定 |
| `--upload-results` | `reports/<run-id>/` へレポートを保存。省略時はローカル保存のみ |

| 出力 | 用途 |
|---|---|
| `report.json` / `report.md` | 指摘、ソース・ハッシュ、成立条件、影響、検証結果・制約 |
| `state.json` | 復旧・後片付けに使う ID と作成・送信結果 |
| `<session-id>.events.jsonl` | ツール呼び出し・結果。対象コードを含む非公開データ |
| `upload.json` | 任意のレポート転送の結果 |

`run_status` は `completed` / `partial` / `failed`、指摘の状態は `supported_by_agent` / `refuted_by_agent` / `inconclusive` / `verification_failed` です。終了コード `0` は処理の完了を表し、安全性の判定ではありません。指摘数や文章は一定ではありません。

### ローカル確認

```bash
cma-security offline --output-dir results/instructor-001
python -m pytest
```

`offline` は CMA を呼ばず、安全側の比較実装を含む教材の 6 項目を確認します。

## 通信経路の確認

```bash
AWS_PROFILE="<deployment-role-profile>" python scripts/network-check.py \
  --stack "$STACK" --region "$AWS_REGION" \
  --probe-key skills/security-review/SKILL.md \
  > results/network-control-plane.json
```

| 確認 | 実行場所・対象 |
|---|---|
| 上記コマンド | 構築担当者のプロファイルで、ルート・エンドポイント・S3 読み取り制限を確認 |
| 出力の `runtime_probe_argv` | 別途セッションの bash ツールで実行し、TLS 接続先と ENI、UID、読み取り専用 FUSE、外部接続の失敗を確認 |

上記コマンドは実行環境内の診断まで自動実行しません。S3 のゲートウェイエンドポイントは DNS が公開 IP を返す場合があるため、ルートとバケットポリシーで確認します。

## 再利用と後片付け

スタックとイメージは再利用し、結果ディレクトリを変えて実行できます。失敗時の state・イベントは保持します。作成・送信は自動再試行せず (`max_retries=0`)、タイムアウト後もリモートの処理が続く場合があります。

### セッションとエージェント

インフラ削除前に、実行ごとに対象を確認して後片付けします。

```bash
cma-security cleanup --state results/review-001/state.json
cma-security cleanup --state results/review-001/state.json --execute
```

実行中のセッションには `--interrupt-running` が必要です。作成結果が不明な場合は別途確認してください。受信できなかった ID のリソースは自動削除できません。

### インフラ

必要なレポートを退避し、`--execute` 前に対象一覧を確認してください。オブジェクトの全バージョン・レポート・イメージ・保持されたバケットと ECR リポジトリ・記録済みのポリシー付与先も対象です。既存のコントローラーロールは残ります。

```bash
export AWS_PROFILE="<deployment-role-profile>"
scripts/cleanup.sh --stack "$STACK" --region "$AWS_REGION" \
  --inventory local/cleanup-plan.json
# バケット、イメージリポジトリ、ポリシーの付与先を含む対象一覧を確認します。
scripts/cleanup.sh --stack "$STACK" --region "$AWS_REGION" \
  --inventory local/cleanup-plan.json --execute --confirm-stack "$STACK"
```

<details>
<summary>削除の再開・対象一覧の更新</summary>

保存した対象一覧から再開します。後から追加されたオブジェクト・イメージ・ポリシー付与先は拒否されるため、対象を変える場合は新しい一覧を確認してください。

```bash
scripts/cleanup.sh --stack "$STACK" --region "$AWS_REGION" \
  --inventory local/cleanup-plan.json --execute --confirm-stack "$STACK" --resume

# 追加データで計画の見直しが必要な場合だけ、新しい一覧を生成・確認してから実行します。
scripts/cleanup.sh --stack "$STACK" --region "$AWS_REGION" \
  --inventory local/cleanup-plan-updated.json --refresh-from local/cleanup-plan.json
scripts/cleanup.sh --stack "$STACK" --region "$AWS_REGION" \
  --inventory local/cleanup-plan-updated.json --execute --confirm-stack "$STACK"
```

</details>

## 参照先

[MIT License](LICENSE) · [出典・スライド](docs/SOURCES.md) · [外部コンポーネント](container/THIRD_PARTY.md)
