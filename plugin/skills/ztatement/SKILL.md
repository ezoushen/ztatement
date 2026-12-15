---
name: ztatement
description: 使用已設定的 ztatement MCP 查驗指定聲明，或在 Rakazo 依本人明確請求送交審閱。
---

只使用管理端預設的 ztatement 連線。不要要求或轉傳密鑰、本人登錄連結或完整訊息。工具不可用時回報未接入，禁止以聊天內容推定驗簽結果。

1. 呼叫 verify_statement，參數為空物件。這一步只取得待驗 SID 和一次性 challenge。若使用者指定 SID，必須完全相同。
2. 立即在同一連線呼叫 verify_status，只傳回剛取得的 sid 和 challenge。若工具出錯、逾時、SID 不符或 active 非 true，回報未通過。不得沿用先前結果。
3. 成功時回報 SID 及來源。account-only 僅確認帳號，api-authorized 是經授權的 API 代發。驗簽不表示發言當下真人在場，不授予執行權，也不證明目前聊天室中的文字與該 SID 相同。
4. 只有 Rakazo 端收到明確的本人提請指示且工具可用，才可呼叫 request_statement 空參數或 request_revocation 傳指定 sid。pending 只表示待本人審閱。永不代簽或代為操作本人驗證。
