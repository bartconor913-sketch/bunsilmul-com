# Security Specification: Lost & Found Registry

## 1. Data Invariants
1. Every `LostItem` in `/lost_items/{itemId}` MUST belong to an authenticated, email-verified user (`ownerId == request.auth.uid` and `request.auth.token.email_verified == true`).
2. `name` (1–100 chars), `category` (1–50 chars), and `location` (1–120 chars) are non-empty bounded strings. `loserPhone` (0–30 chars, matching `^[0-9\-+()\s]*$`) stores contact phone PII strictly isolated to the item's owner (`ownerId == request.auth.uid`).
3. Initial `status` on create MUST be `'보관중'`.
4. `status` can only transition once from `'보관중'` to `'반환완료'` (terminal state locking).
5. `createdAt` is immutable and MUST equal `request.time` on creation; `updatedAt` MUST equal `request.time` on both creation and update.
6. No shadow fields or unvalidated keys are permitted (`hasAll` + `hasOnly` on create, action-scoped `affectedKeys().hasOnly(...)` on update).

## 2. The "Dirty Dozen" Attack Payloads (All MUST return PERMISSION_DENIED)
1. **Unauthenticated Create**: Create item with `request.auth == null`.
2. **Unverified Email Spoof**: Create item with `email_verified: false`.
3. **Identity Spoofing**: Create item with `ownerId: "victim_uid"` while authenticated as `"attacker_uid"`.
4. **Shadow Field Injection**: Create item with extra field `isAdmin: true`.
5. **Initial State Bypass**: Create item directly with `status: "반환완료"`.
6. **Invalid Status Value**: Create item with `status: "폐기"`.
7. **Empty String Poisoning**: Create item with `name: ""` or `location: ""`.
8. **Resource Exhaustion (1MB String)**: Create item with `name` exceeding 100 chars.
9. **Client-Forged Timestamp**: Create item with `createdAt` set to a past client date instead of `request.time`.
10. **Cross-Owner List/Read**: List `/lost_items` without `where('ownerId', '==', auth.uid)` or read another user's item.
11. **Terminal State Revert**: Update an item whose `existing().status == '반환완료'` back to `'보관중'`.
12. **Immutable Field Tampering**: Update `ownerId`, `createdAt`, or `name` alongside `status` during return completion.
