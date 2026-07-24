# Indicators of Compromise (IOC)

**Инцидент:** INC-2026-07-22-001
**Все индикаторы синтетические** (RFC 5737, лабораторная симуляция)

---

## Сводка IOC

| Тип | Значение | Контекст |
|---|---|---|
| IP | 203.0.113.45 | C2-сервер (получатель эксфильтрируемых данных) |
| Домен | temp-share.xyz | Хостинг payload (download URL) |
| URL | http://temp-share.xyz/payload.exe | Ссылка загрузки вредоносного файла |
| Порт | 8443/TCP | Нестандартный порт C2-канала (вместо 443) |
| Файл | C:\Windows\Temp\svchost.exe | Вредоносный бинарник (замаскированный payload) |
| Процесс | svchost.exe (PID 2048) | Запущен из C:\Windows\Temp\ (нетипичное расположение) |
| Путь | C:\Windows\Temp\ | Директория размещения malware |

---

## Дополнительные индикаторы (запланированы к извлечению)

| Тип | Значение | Статус |
|---|---|---|
| User-Agent | Извлекается из PCAP | Ожидается анализ сетевого дампа |
| SHA256 (svchost.exe) | Будет рассчитан при анализе карантинного файла | Ожидается |
| SHA256 (payload.exe) | Будет рассчитан | Ожидается |
| TLS-сертификат C2 | Subject, Issuer, отпечаток | Ожидается извлечение из PCAP |
| Учётка Jenkins | Учётная запись, из-под которой работал Java-процесс | Требует анализа логов Jenkins |

---

## Поиск по инфраструктуре

После извлечения IOC рекомендуется:

1. **EDR**: поиск хеша svchost.exe, пути C:\Windows\Temp\svchost.exe, сетевого индикатора 203.0.113.45:8443 по всем агентам
2. **Прокси-логи**: поиск temp-share.xyz — не загружал ли что-то ещё
3. **FW / NetFlow**: поиск 203.0.113.45 во всех логах, поиск других нестандартных исходящих соединений (>1 ГБ/час)
4. **Jenkins**: проверка credentials.xml, логов Groovy-скриптов, неавторизованных API-вызовов
5. **DNS**: поиск temp-share.xyz в DNS-логах (возможный beaconing до инцидента)
6. **Все build-серверы**: проверка на наличие svchost.exe в C:\Windows\Temp\

---

## Формат для импорта в Threat Intelligence Platform

### STIX 2.1 (структура)

```json
{
  "type": "bundle",
  "objects": [
    {
      "type": "indicator",
      "pattern": "[ipv4-addr:value = '203.0.113.45']",
      "pattern_type": "stix",
      "name": "C2 Server - INC-2026-07-22-001",
      "indicator_types": ["malicious-activity"],
      "valid_from": "2026-07-22T17:25:00Z"
    },
    {
      "type": "indicator",
      "pattern": "[domain-name:value = 'temp-share.xyz']",
      "pattern_type": "stix",
      "name": "Payload hosting domain - INC-2026-07-22-001",
      "indicator_types": ["malicious-activity"],
      "valid_from": "2026-07-22T17:20:00Z"
    },
    {
      "type": "indicator",
      "pattern": "[url:value = 'http://temp-share.xyz/payload.exe']",
      "pattern_type": "stix",
      "name": "Payload download URL - INC-2026-07-22-001",
      "indicator_types": ["malicious-activity"],
      "valid_from": "2026-07-22T17:20:00Z"
    },
    {
      "type": "indicator",
      "pattern": "[file:name = 'svchost.exe' AND file:parent_directory_ref.path = 'C:\\\\Windows\\\\Temp\\\\']",
      "pattern_type": "stix",
      "name": "Malware binary masquerading as svchost.exe - INC-2026-07-22-001",
      "indicator_types": ["malicious-activity"],
      "valid_from": "2026-07-22T17:22:00Z"
    },
    {
      "type": "indicator",
      "pattern": "[network-traffic:dst_port = 8443 AND network-traffic:dst_ref.value = '203.0.113.45']",
      "pattern_type": "stix",
      "name": "C2 channel on non-standard port - INC-2026-07-22-001",
      "indicator_types": ["malicious-activity"],
      "valid_from": "2026-07-22T17:25:00Z"
    }
  ]
}
```

### Sigma-правило (пример для детекта certutil download)

```yaml
title: Suspicious certutil download from external URL
status: experimental
description: Detects certutil used as downloader for payload from external URL
author: SOC L1/L2
date: 2026-07-22
logsource:
    product: windows
    category: process_creation
detection:
    selection:
        Image|endswith: '\certutil.exe'
        CommandLine|contains:
            - '-urlcache'
            - '-split'
            - '-f'
    condition: selection
level: high
tags:
    - attack.t1105
    - attack.t1140
    - attack.defense_evasion
```

### Sigma-правило (svchost.exe из нетипичной директории)

```yaml
title: svchost.exe executed from non-standard directory
status: experimental
description: Detects svchost.exe running from C:\Windows\Temp or other unusual locations
author: SOC L1/L2
date: 2026-07-22
logsource:
    product: windows
    category: process_creation
detection:
    selection:
        Image|endswith: '\svchost.exe'
    filter_legitimate:
        Image|startswith:
            - 'C:\Windows\System32\'
            - 'C:\Windows\SysWOW64\'
    condition: selection and not filter_legitimate
level: critical
tags:
    - attack.t1036.005
    - attack.masquerading
    - attack.defense_evasion
```