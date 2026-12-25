# Jojo's Hospital — Ransomware & Exfiltration (KC7)

- Escopo: **321 hosts**
- Dwell time: **2024-05-01 → 2024-06-17**
- Pivôs: `RQJQ-MACHINE` (`evbrowne`) → `AMFB-MACHINE` (`andavis`, `10.10.0.1`)
- E-mail anômalo: `MAIL-SERVER01` (`203.0.113.1`, Windows CE)

## Timeline (UTC)
- `<= 2024-05-01` — Isca `raisinkanes.com` / `nothing-to-see-here` (`Raisin_Kane_Promo_Offer.docx`, `Raisin_Kane_Free_Meal_Voucher.pdf`); download de `cobaltstrike.exe` em `RQJQ-MACHINE`.
- `2024-05-01 10:26:17` — C2: `cobaltstrike.exe --connect 93.238.22.122:50050` (`RQJQ-MACHINE`).
- `2024-05-14 12:24:45` — C2: `cobaltstrike.exe --connect 93.238.22.123:50050` (`AMFB-MACHINE`).
- `2024-05-20 00:00:00` — Login bem-sucedido em `MAIL-SERVER01` (`andavis`, `203.0.113.1`).
- `2024-05-14..06-17` — `advanced-ip-scanner.exe /silent` em `AMFB-MACHINE`; coleta de `network_diagrams.pdf` e `credentials.txt` em `important_network_info.zip`.
- `2024-06-17 13:34:30` — Download `lockbyte_ransomer.exe` (`edge.exe`).
- `2024-06-17 13:35:12` — Cópia para `\\jojos-hospital.org\shared\spread_ransomware.exe`.
- `2024-06-17 14:22:29` — Download `patient_data_exporter.exe` (`chrome.exe`).
- `2024-06-17 14:23:25` — Exfiltração (3x): `\\jojos-hospital-server\important_data\patient_records` → `patient_data_1.zip`.
- `2024-06-17 14:49:02` — Nota `We_Have_Your_Data_Pay_Up.txt` (`explorer.exe`).
- `2024-06-17 17:36:47` — `cmd.exe /c del C:\Users\andavis\Documents\patient_data_*.zip`.

## Hashes (SHA-256)
- `lockbyte_ransomer.exe` (file): `d2626aab4a95836b17c9abae2e7fdca20f052fcc0e599a8ad16ea6deabcc0b22`
- `patient_data_exporter.exe` (file): `4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce`
- `patient_data_exporter.exe` (proc): `0d663ea9485770015ce187c5796b5e171bcf4b14d48175e7189a3456ccd8cb16`

## KQL
```kql
FileCreationEvents | where filename endswith ".encrypted" | distinct hostname

ProcessEvents
| where process_commandline has "C:\\ProgramData\\" and process_commandline has ".exe"
   or (process_commandline has "\\Downloads\\" and process_commandline has "/silent")
| project timestamp, hostname, username, process_commandline

ProcessEvents
| where process_name == "cmd.exe" and process_commandline has "del" and process_commandline has ".zip"
| project timestamp, hostname, username, process_commandline
