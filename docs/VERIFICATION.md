# Verification record / 検証記録

Recorded on December 9–10, 2026. This is a personal sample, not an AWS benchmark or certification.

2026 年 12 月 9〜10 日の記録です。個人のサンプルに対する確認であり、AWS 公式のベンチマークや認証ではありません。

## Local checks / ローカルの確認

| Check / 確認 | Result / 結果 |
|---|---|
| Application and infrastructure regression tests / アプリケーション・インフラの回帰テスト | All 96 tests passed after switching to AnthropicBedrock 2.16.0 and clarifying report phase labels, using Python 3.11.5, pytest 9.2.0, boto3 1.44.21 and jsonschema 4.26.0. / AnthropicBedrock 2.16.0 への移行とレポートの段階表示の修正後、96 件のテストが成功しました。 |
| SDK transport / SDK による通信処理 | Exercised the actual AnthropicBedrock SDK with HTTP fixtures: AWS signing, agent/session/event APIs, SSE decoding, cleanup APIs, refreshed role credentials, redirects disabled, and no automatic retries on transport or service failures. No AWS calls. / 実 SDK とテスト用 HTTP 応答で、署名、各 API、ストリーム、ロール認証情報の更新、リダイレクトと自動再送の抑止を確認しました。AWS は呼び出していません。 |
| Bundled exercise / 同梱教材 | All six deterministic instructor checks passed: SQL injection and path traversal, rejection by the safe implementations, and valid inputs accepted by those implementations. No model or AWS calls. / 六つの講師用チェックが成功しました。モデル・AWS の呼び出しは行いません。 |
| Wheel packaging / wheel の配布内容 | Built the wheel, imported it outside the source tree, and ran the same six checks successfully with its bundled fixtures, prompts and schema. / ソースツリー外から wheel の内容を読み込み、同梱ファイルを使う六つの確認に成功しました。 |
| Python and shell syntax / 構文 | Parsed 24 Python files and checked five shell entry points with `bash -n`. / Python 24 ファイルとシェルの五つの入口を確認しました。 |
| README command parity / README の手順 | All 20 Bash blocks across both languages passed `bash -n`; commands match after excluding comments. / 日英合わせて 20 個の Bash ブロックを検査し、コメントを除くコマンドの一致を確認しました。 |
| CloudFormation schema / CloudFormation のスキーマ | cfn-lint 1.62.0 reported zero errors and 15 `W3037` warnings for new `bedrock:*Anthropic*` actions absent from its IAM action catalog. The action names were checked against the public CMA security guide. The lint process exited with code 4 because warnings remain. / エラーは 0 件です。新しい IAM アクションに対するカタログ警告 15 件が残り、終了コードは 4 です。 |
| ARM64 image build / ARM64 イメージ | Built the COPY-only image from staged inputs with network disabled for build steps. Docker reported two advisory warnings for the required `BASE_IMAGE` argument and explicit ARM64 platform. / 準備済み資材からビルドしました。必須のベースイメージ引数と明示した ARM64 指定について、Docker の警告が二つ残ります。 |
| Container smoke / コンテナの起動確認 | With `--network=none`, checked Python, SQLite, CA certificates, Mountpoint 1.25.0 and libfuse under UID 65534. Started the official runner with `agentcore --tool-user=65534:65534` and received HTTP 200 from its loopback `/ping`. / 外部通信を無効にし、依存物と runner の起動を確認しました。 |

The application tests cover event correlation, incomplete streams, failure persistence, source mismatches, evidence validation, cleanup boundaries and CLI configuration. They use simulated service responses and do not demonstrate live CMA behavior.

回帰テストでは、メッセージとイベントの対応、不完全なストリーム、失敗の保存、ソース不一致、根拠の照合、後片付けの対象範囲、CLI 設定を確認しています。サービス応答はテスト用のものです。実 CMA の動作を確認した結果ではありません。

The observed source manifest is reported by the model and checked against the local manifest. It is not independent filesystem attestation. Recorded commands and output provide evidence to inspect, not a guarantee that the model's security conclusion is correct.

観測したソースの一覧はモデルの自己報告であり、ローカルの一覧と照合します。独立したファイルシステムの証明ではありません。実行記録と出力は人が確認する根拠であり、モデルのセキュリティ上の結論を保証しません。

## Earlier private-network exercise / 以前の閉域検証

A separate environment was exercised on December 8, 2026 in `us-west-2`. Its recorded checks passed for isolated routing without NAT/IGW default routes, interface-endpoint TLS peers, denied Internet connectivity, a read-only S3 Skill mount, and a CMA response containing a synthetic value read from that mount. S3 used a gateway endpoint and was assessed through routing and bucket-policy checks, not interface-endpoint IP matching.

別の環境で、2026 年 12 月 8 日に `us-west-2` で閉域の実機確認を行いました。NAT / IGW へのデフォルトルートがないこと、インターフェイスエンドポイントと TLS 接続先の一致、外部インターネット接続の失敗、読み取り専用の S3 スキル、マウントした検証用の値を CMA が読み取って応答することを確認した記録があります。S3 はゲートウェイエンドポイントを使い、ルートとバケットポリシーで確認しています。

That record informed this sample's architecture. It does not validate this repository's CloudFormation deployment or security-review workflow end to end. Private resource identifiers and raw service logs are not included in this repository.

この記録をサンプルの設計に反映しています。このリポジトリの CloudFormation による配備やセキュリティレビュー全体を、エンドツーエンドで確認した結果ではありません。実環境のリソース ID とサービスログは同梱していません。

## End-to-end AWS verification / AWS エンドツーエンド検証

On December 10, 2026, this repository's scripts deployed the foundation and AgentCore Runtime stacks in `us-west-2`. The COPY-only Linux ARM64 image was pushed to the foundation's ECR repository and deployed by digest on AgentCore Runtime V2 in VPC mode.

2026 年 12 月 10 日に、本リポジトリのスクリプトで事前準備用と AgentCore Runtime 用のスタックを `us-west-2` へ配備しました。COPY のみで構成する Linux ARM64 イメージを ECR へ登録し、digest を指定して VPC モードの AgentCore Runtime V2 で使用しました。

The controller used `anthropic[bedrock]==2.16.0` and the generated `CallerPolicyArn` attached to a dedicated assumed role. Model calls used the configured session role and `us.anthropic.claude-opus-5-5`; this overrides the sample's default Sonnet profile. The review used `--max-workers 2`, `--max-findings 2`, and `--upload-results`, with the unchanged bundled `fixtures/repository/service.py`.

コントローラーは `anthropic[bedrock]==2.16.0` を使用し、生成された `CallerPolicyArn` を付与した専用ロールを引き受けました。モデルの呼び出しには設定したセッションロールと `us.anthropic.claude-opus-5-5` を使いました。サンプルの既定値である Sonnet のプロファイルから変更しています。レビューは同梱の `fixtures/repository/service.py` を変更せず、`--max-workers 2`、`--max-findings 2`、`--upload-results` で実行しました。

| Check / 確認 | Result / 結果 |
|---|---|
| Infrastructure and input staging / 配備と入力配置 | Both stacks completed; authored Skills and the fixture were uploaded by the sample scripts. / 二つのスタックの作成が完了し、自作スキルと教材をスクリプトで配置 |
| Control-plane network checks / ネットワーク設定 | All nine checks passed, including isolated routes, expected endpoints, security-group rules, and a denied source-object GET outside the S3 endpoint. / 隔離ルート、エンドポイント、セキュリティグループ、エンドポイント外からの S3 読み取り拒否を含む 9 項目が成功 |
| Runtime diagnostics / 実行環境内の診断 | All seven checks passed in actual bash tool output: UID 65534, five interface-service TLS peers matching endpoint ENIs, FUSE mount, read-only mount, EROFS on attempted write, failed external connection, and fixture SHA-256 match. / 実際の bash ツール結果で UID、5 サービスの接続先、FUSE、読み取り専用、書き込み時の EROFS、外部接続の失敗、教材のハッシュ一致を確認 |
| Investigation / 調査 | One investigation session completed and reported two candidates: SQL injection and path traversal. The observed source manifest matched the local snapshot. / 一つの調査セッションで 2 件の候補を報告し、観測したソース一覧とローカルの一致を確認 |
| Verification / 検証 | Two separate verification sessions returned `supported`; both reported executed reproductions with safe comparison implementations. Complete reproduction scripts and output matched recorded tool events. / 別々の検証セッションで 2 件とも `supported` となり、安全側の実装との比較を含む再現コード全体・出力を実行イベントと照合 |
| Reports / レポート | `run_status=completed`, both `review_status=supported_by_agent`, no workflow errors, and report-schema validation passed. / ワークフロー完了、2 件とも指摘を支持、処理エラーなし、スキーマ検査成功 |
| S3 upload / S3 保存 | Both reports uploaded; reading them back with the controller role produced bytes identical to local `report.json` and `report.md`. / コントローラーロールで読み戻し、二つのレポートがローカルの内容と完全一致 |

These observations apply to this environment, model profile, and small fixture. A model's `supported` verdict is not independent proof that a finding is correct, and this run does not measure detection coverage for other repositories. The external-connectivity probe tested one destination and is interpreted together with the VPC configuration checks. Private resource identifiers and raw events remain outside this repository.

この結果は、使用した環境・モデル・小さな教材についての観測です。モデルの `supported` 判定だけで指摘の正しさを証明するものではなく、他のリポジトリに対する検出性能も測定していません。外部接続の試験は一つの接続先を対象とし、VPC の設定確認と合わせて評価しています。実環境のリソース ID とイベント原本は、本リポジトリの外で保存しています。

Read model notes in their phase's context. Investigation notes precede independent verification. Each finding's `verification.limitations` preserves the verifier's self-report before the controller associates `evidence_event_ids`. The live model reported that event IDs were unavailable; the controller subsequently filled them from exact script/output matches. `reproduction.exit_code=0` was also model-reported: the tool events directly established `is_error=false` and matching output, not a separate process exit-code field.

モデルが書いた制約は、その段階の説明として読みます。調査役の記述は独立した検証より前のものです。各指摘の `verification.limitations` は、コントローラーが `evidence_event_ids` を対応付ける前の検証役の自己報告を保持します。実機ではモデルが「イベント ID は見えない」と報告し、その後コントローラーがコード・出力の完全一致から ID を補いました。`reproduction.exit_code=0` もモデルの報告です。ツールイベントで直接確認したのは `is_error=false` と出力の一致であり、独立したプロセス終了コードの欄ではありません。

After the live run, report labels were clarified to distinguish these phases. Saved live events were replayed locally through the controller: both findings and their verification records remained identical, and the original evidence was preserved. This final presentation change was tested locally; it was not a new AWS run or S3 upload.

実機検証後、これらの段階を区別する説明をレポートへ追加しました。保存した実行イベントをコントローラーでローカル再生し、2 件の指摘と検証記録が変わらないことを確認しています。元の証跡は保持しています。この表示の修正はローカルで確認したもので、AWS での再実行や S3 への再保存は行っていません。

The initial foundation attempt hit the account's VPC quota. The failed stack and its empty retained ECR repository were removed; deployment resumed after the effective quota increased. Existing unrelated VPCs were not modified.

最初の配備は検証アカウントの VPC 上限で失敗しました。失敗したスタックと保持された空の ECR リポジトリを削除し、実効上限が増えた後に配備を再開しました。既存の別用途の VPC は変更していません。

## Cleanup / 後片付け

Cleanup completed using the recorded session IDs and a stack-specific inventory. The four test sessions were deleted and three agents archived. Both CloudFormation stacks reached `DELETE_COMPLETE`; the dedicated VPC, retained S3 buckets, ECR repository, log group, caller policy and temporary controller role were confirmed absent. Local verification evidence was retained. Unrelated VPCs were not modified.

記録したセッション ID と検証スタック固有の一覧に基づいて後片付けを完了しました。検証用セッション 4 件を削除し、エージェント 3 件をアーカイブしました。二つの CloudFormation スタックの `DELETE_COMPLETE` と、専用 VPC、保持設定の S3 バケット、ECR リポジトリ、ロググループ、呼び出し元ポリシー、一時コントローラーロールの削除を確認しました。ローカルの証跡は保持しています。他の VPC は変更していません。

See [Sources](SOURCES.md) for the public guides and external inputs used.
