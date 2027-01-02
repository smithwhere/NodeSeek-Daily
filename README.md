# NodeSeek 每日签到

GitHub Actions 每天北京时间 00:01 触发签到，固定领取 5 鸡腿。定时任务可能延迟或遗漏，也可以在 Actions → NodeSeek 自动签到 中选择 **Run workflow** 手动运行。当天已签到时，任务同样视为成功。

定时和手动运行都只签到，不访问交易区或自动回帖。旧版回帖设置和未完成的回帖记录会被忽略，无需清空加密状态。

## Secrets

在 Settings → Secrets and variables → Actions 保存：
- `NS_USERNAME`：NodeSeek 用户名
- `NS_PASSWORD`：NodeSeek 密码
- `YESCAPTCHA_KEY`：YesCaptcha API 密钥
- `COOKIE_ENCRYPTION_KEY`：专用 Fernet 加密密钥，不应删除或随意更换
- `NS_COOKIE`：可选，有效 Cookie 优先使用；失效时重新登录

首次运行没有 Cookie 时使用账号密码登录。如果 NodeSeek 要求邮箱/短信验证新设备，脚本会停止并提示先配置已登录的 `NS_COOKIE`，不会把验证跳转误报为成功。此状态会加密写回，后续跳过付费登录，直到更新 `NS_COOKIE`。

日常运行优先使用 `.state/nodeseek.enc` 中的加密 Cookie。有上次账号密码登录成功的日期记录时，脚本按北京时间计算日期差，满 5 天后在下一次运行时尝试主动刷新会话。每日签到时间不变。
持久化文件长期保留，不设置客户端到期时间；实际会话是否有效由 NodeSeek 服务端决定。服务端失效后自动重新登录和更新。
新 Cookie 用专用 Secret 加密后立即写回仓库，并重新读取、建立 Cookie 会话后继续签到。
写回使用工作流的 `GITHUB_TOKEN`（仅需 contents: write），无需个人访问令牌。

用户名密码登录通过 YesCaptcha Turnstile 服务，可能消耗服务余额。
密码、API 密钥和 Cookie 不写入代码、日志或公开文件。

## 自动更新 NS_COOKIE

配置一次后，脚本会在签到确认会话有效后，自动获取当前会话的 Cookie 并同步到仓库 Secret `NS_COOKIE`。既支持自动登录取得的新 Cookie，也支持已有有效会话；Cookie 内容没有变化时不重复写入。会话仍会加密保存在 `.state/nodeseek.enc` 中。

启用步骤：
1. 在 GitHub Settings → Developer settings → Personal access tokens → Fine-grained tokens 创建令牌，仅选择此仓库，Repository permissions 中授予 **Secrets: Read and write**，并设置合适的到期时间。
2. 将令牌保存为本仓库 Actions Secret **`NS_COOKIE_WRITE_TOKEN`**。不要将令牌写入代码、仓库变量或聊天。令牌到期后需要更新。
3. 在 Actions 手动 **Run workflow**；出现“已自动更新仓库 NS_COOKIE”表示同步成功。

普通工作流 `GITHUB_TOKEN` 的 `contents: write` 不能更新 Actions Secrets，不能代替此令牌。未配置 `NS_COOKIE_WRITE_TOKEN` 时会明确提示未同步，继续原有加密持久化流程；配置后若公钥获取、加密上传或状态保存失败，任务以失败退出，后续可手动重跑同步，不会把失败标记为成功。

Cookie 使用仓库公钥和 LibSodium sealed box 加密后上传，日志不输出 Cookie 或令牌。仅导出适用于 `https://www.nodeseek.com/` 的 Cookie，自动同步后更新种子指纹，避免下次运行把自动写入的 Secret 误当作手动替换而覆盖会话。
这项功能不能代替 NodeSeek 的邮箱、短信或 2FA 验证。若站点要求人工验证，仍需在浏览器完成验证并手动更新一次 `NS_COOKIE`；验证未完成或 Cookie 无效时不会覆盖 Secret。

接口及权限依据：[GitHub Actions Secrets API](https://docs.github.com/en/rest/actions/secrets#create-or-update-a-repository-secret)。

## 签到验证与重试

签到遇到明确的 Cloudflare 验证拦截时，在同一次运行中保留会话，分别等待 20 秒、40 秒，最多发送 3 次签到请求；这不会启动新的工作流。仅重试被验证页拒绝的签到，不重试未知 403 或结果不明的网络请求，也不会因此触发 YesCaptcha 付费登录。持续拦截仍以失败退出，不会伪报签到成功。
这项处理只应对短时拦截，不能保证 GitHub 托管 Runner 的网络通过站点风控。Cloudflare 验证拦截不等于 NodeSeek Cookie 失效，刷新 Cookie 或登录验证码也不能保证消除网络拦截。
GitHub 定时任务可能延迟，公开仓库长期无活动时平台可能暂停定时执行。
