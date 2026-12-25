# scenario-g-tampered

Scenario G：證據竄改

碩士論文〈以 SBOM 為核心之 CI/CD 管線供應鏈安全管控設計與實證評估〉第四章 §4.2.7 情境測試（實作正確性驗證）用 repository。

- 管線：`.github/workflows/devsecops.yml`（單一 job：SBOM 生成 → 漏洞掃描 → Policy Gate → 證據簽章 → 上傳；另有模擬部署 job）
- 只接受手動觸發（Actions → Run workflow）
- 本 repository 含 lodash@4.17.4，管線預期判定為 BLOCK；竄改在證據離開管線後於本機進行，再以鎖定的簽章身分驗證
- 對照組 `attacker-resign.yml`：以另一個 workflow 身分簽署偽造證據，說明鎖定簽章身分的必要性

本 repository 刻意包含已知漏洞的舊版套件，僅供研究用途，請勿用於正式環境。
