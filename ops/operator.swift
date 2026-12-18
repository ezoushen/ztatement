// Only the local operator sees the system prompt. This does not sign a message.
import Foundation
import LocalAuthentication

let local = LAContext()
local.touchIDAuthenticationAllowableReuseDuration = 0
local.localizedCancelTitle = "取消讀取"
guard local.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) else { exit(1) }
let standing = CommandLine.arguments.count == 3 && CommandLine.arguments[2] == "--standing"
let direct = CommandLine.arguments.count == 3 && CommandLine.arguments[2] == "--direct"
let card = CommandLine.arguments.count == 3 && CommandLine.arguments[2] == "--card"
guard CommandLine.arguments.count == 2 || standing || direct || card else { exit(2) }
let ref = CommandLine.arguments[1]
if ref == "--check" { exit(0) }
guard ref.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil else { exit(2) }
let duration = standing ? "常駐讀取及全群組查驗，直到撤銷" : "限一小時讀取"
let reason = direct
    ? "核准 ztatement 新增 Bot 私訊存證，編號 \(ref.prefix(12))。含你向所有 Bot 發出的新文字和 API 代發，常駐至撤銷，存證有效 14 天。"
    : card
    ? "核准 ztatement 卡片授權讀取，編號 \(ref.prefix(12))。Rakazo 中你與指定 Bot 的私訊串裡的授權卡片和你的第一則直接回覆，常駐至撤銷。"
    : "核准 ztatement \(duration)，編號 \(ref.prefix(12))。Rakazo 所有有效群組中你的訊息，含 API 代發。"
local.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, _ in
    exit(success ? 0 : 1)
}
DispatchQueue.main.asyncAfter(deadline: .now() + 120) {
    local.invalidate()
    exit(1)
}
dispatchMain()
