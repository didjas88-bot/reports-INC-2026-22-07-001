# Кейс: реагирование на инцидент — компрометация build-сервера через CI/CD

**Тип:** лабораторная симуляция (домашний IR-стенд)
**Дата проведения:** 2026-07-22
**Моя роль:** SOC-аналитик (L1/L2), весь цикл реагирования выполнен самостоятельно
**Полный отчёт:** [report.md](./report.md)

---

## 1. Краткая сводка (Executive Summary)

Симулированный инцидент P1/CRITICAL: компрометация dev-build-сервера (аналог Jenkins-агента) с эксфильтрацией 2.1 ГБ данных на внешний C2-сервер через нестандартный порт 8443. Полный цикл реагирования выполнен в домашней лаборатории: детект, классификация по MITRE ATT&CK, сдерживание, сбор улик, IOC-извлечение, post-mortem с рекомендациями.

**Ключевые метрики:**
- Время от алерта до изоляции: 15 минут
- Время до полного сдерживания: 30 минут
- Скомпрометированные артефакты: API-ключи Firebase, строки подключения к БД, PII-файл
- Маппинг на MITRE ATT&CK: 8 подтверждённых техник, 2 на проверке
- Извлечено IOC: 7 (IP, домен, URL, порт, путь к файлу, процесс, путь)

---

## 2. Сценарий атаки (Kill Chain)

```
[Jenkins compromise]
      ↓
[Java-процесс → cmd.exe] — T1059.003
      ↓
[certutil -urlcache -f] — T1105, T1140
      ↓
[Загрузка payload.exe, переименование в svchost.exe] — T1036.005
      ↓
[Запуск из C:\Windows\Temp\] — LOLBins / Masquerading
      ↓
[C2-канал на 203.0.113.45:8443] — T1071.001, T1571
      ↓
[Чтение application.properties, google-services.json, PII] — T1005
      ↓
[Эксфильтрация 2.1 ГБ за 40 минут] — T1041
```

Паттерн атаки соответствует реальным группам, эксплуатирующим CI/CD (Kinsing-подобные ботнеты, supply-chain через Jenkins).

---

## 3. Моя роль и выполненные действия

### Обнаружение и классификация
- Получен SIEM-алерт «Подозрительный исходящий трафик на нестандартный порт»
- Классифицировал как P1/CRITICAL по объёму (>1 ГБ/час) и целевым файлам
- Построил предварительную гипотезу атаки до начала сдерживания

### Сдерживание (Containment)
- Изолировал хост на уровне VLAN (без выключения — сохранение volatile state)
- Заблокировал C2 IP 203.0.113.45 и порт 8443 на периметровом FW
- Сделал DNS sinkhole для домена temp-share.xyz
- Приостановил процесс svchost.exe (PID 2048) через EDR — без kill, для сохранения памяти
- Снял RAM-дамп (WinPmem) с зафиксированным SHA256

### Сбор улик (Forensics)
- Volatile-данные: netstat, process tree, handles, scheduled tasks, services, registry autorun
- Event Logs: Security, System, PowerShell, Sysmon
- Копии вредоносных файлов с хешами
- Оформлен Chain of Custody

### Анализ (Detection & Analysis)
- Маппинг на 8 техник MITRE ATT&CK
- Планирование глубокого анализа: Volatility (pslist, malfind, netscan, hashdump, yarascan), Autopsy для диска, Hayabusa/Chainsaw для EVTX, Zeek/Wireshark для PCAP

### Эскалация
- Уведомление CISO, DevOps Lead, владельцев данных, Legal (регуляторные риски ФЗ-152/GDPR)
- Согласование плана пересборки сервера и ротации секретов

### Post-mortem
- Выявлены 4 фундаментальные проблемы: отсутствие egress-фильтрации, секреты в открытом виде, нет Application Control, слабый мониторинг Jenkins
- Подготовлены 10 долгосрочных мер с дедлайнами и ответственными

---

## 4. Инструменты и техники

| Категория | Инструменты |
|---|---|
| SIEM/Detection | Sigma-правила, KQL, корреляция по NetFlow + Sysmon |
| Forensics (memory) | Volatility 3 (pslist, pstree, malfind, netscan, hashdump, yarascan), WinPmem |
| Forensics (disk) | Autopsy/Sleuth Kit, FTK Imager, MFT/USN-анализ, Prefetch |
| Forensics (logs) | Hayabusa, Chainsaw, Plaso, Timesketch |
| Network | Wireshark, tshark, Zeek, Moloch/Arkime |
| Reverse engineering | Ghidra, IDA, Detect It Easy, CAPEv2, ANY.RUN |
| Threat intel | MITRE ATT&CK, VirusTotal, MalwareBazaar, ThreatFox, MISP |
| Containment | EDR (network isolation, process suspend), NGFW, DNS sinkhole |

---

## 5. Lessons Learned

1. **Детект важнее предотвращения** — EDR-алерт сработал на исходящий трафик 2.1 ГБ, но атака шла 40 минут до этого. Нужны правила на command-line certutil, запуск .exe из %TEMP%, нестандартные исходящие порты.
2. **LOLBins маскируются легитимно** — certutil как downloader, svchost.exe из Temp — классика, но SIEM не мониторил эти паттерны.
3. **Сдерживание не равно выключение** — для dev-среды сохранение RAM приоритетнее восстановления uptime. Volatile state часто содержит ключи к расшифровке атаки.
4. **Секреты на ФС = скомпрометированы автоматически** — Vault/Secrets Manager обязателен, plaintext в Jenkins workspace = zero defense.
5. **Egress-фильтрация = дефолт-deny** — build-сервер не должен иметь прямой выход в интернет на произвольные порты.
6. **MITRE ATT&CK как язык общения** — маппинг на 8 техник занял 15 минут и сразу дал общую картину для всех участников (SOC, NetOps, DevOps, CISO).

---

## 6. Что планирую развить

- Полный reverse engineering бинарника svchost.exe в Ghidra (C2-протокол, kill-switch)
- Поведенческий анализ в CAPEv2 с записью всех сетевых обращений
- YARA-правило по уникальным строкам бинарника
- Super-timeline в Plaso + Timesketch для всей экосистемы артефактов
- Sigma-правила для детекта повторного появления IOC в инфраструктуре

---

**Дисклеймер:** Все IP, домены, имена хостов и хеши в отчёте — синтетические, инцидент полностью симулирован в изолированной лабораторной среде.