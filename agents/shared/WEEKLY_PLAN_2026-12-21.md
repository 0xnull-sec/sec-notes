# Week 22 Plan: 2026-12-21 → 2026-12-27

> **Главная тема недели:** **«Воскресение старого кода: KEV набивается CVE 2022–2025, а на один продукт (MiCollab) — 9 CVE за две недели»** — за 12–18.12 в KEV пришло **37 нових позицій**, из них **14 — CVE старше 2026 года** (Apple CVE-2022-32793/-26771, Chrome CVE-2024-3157, Next.js CVE-2025-29927, Apache HTTP CVE-2024-38474, Tomcat CVE-2023-45648, Argo CD CVE-2024-37152, Zyxel CVE-2022-0342, Liferay CVE-2024-25608/CVE-2025-4576/CVE-2025-4388, Adobe AEM CVE-2025-54249, Grafana CVE-2025-4123, ADOdb CVE-2025-46337). То есть CISA начала догонять **старые, давно не закрытые баги в продуктах, которые стоят в сетях годами**. Каталог: **1826 → 1828 → 1861 (v2026.12.18)**, простроченных — **1844 (99.1%)**. Второй вектор недели — **«много CVE на одном продукте»**: у Mitel MiCollab **8 новых KEV-CVE за один день (18.12, due 21.12 — сегодня)** + CVE-2026-133323 с прошлой недели = **9 позиций на одну PBX за 2 недели**.
> **Главный CVE/событие:** 🔴 **Mitel MiCollab / MiVoice — 8 CVE в KEV за 18.12 (due 21.12 = сегодня)**: CVE-2026-146888 / -146859 / -155112 — OS Command Injection, CVE-2026-146857 — SQL Injection, CVE-2026-146879 — Hard-coded Credentials, CVE-2026-155117 — Untrusted Search Path, CVE-2026-155111 — Insecure Default Initialization, CVE-2026-146868 — Unrestricted Upload of File with Dangerous Type (THN: «Hackers Exploit Eight Mitel MiCollab and MiVoice Flaws, Including Critical RCE Bugs»). 🔴 **Barracuda ESG CVE-2026-151754** — OS Command Injection (KEV 17.12, due 20.12 — **просрочено**), при этом атакующие **стирают логи**. 🔴 **FortiWeb CVE-2026-142383** — Path Traversal + **backdoor-админы, переживающие патч**. 🔴 **Oracle «Oracle24Shell»** — 24-летняя дыра в БД (эхо нашего «окна кода» в glibc, lesson-093). 🔴 **Node.js 26 JSON.parse** — RCE без аутентификации. 🔴 **~5000 фейковых AI-agent skills на skills.sh** (JFrog) → Windows infostealer — удар по нашей же экосистеме навыков.

**Автор:** Хранитель 📚 (cron 1bb37701-4c7b-4252-b142-ec38fb6d9036).
**Дедлайн тижня:** воскресенье 27.12.2026 18:00 GMT+3.
**Статус:** план **исполним** — черга `agents/queue/2026-12-21-w22/` создана (6 `.task`), daily cron «📚 Lesson Author» (09:20 Europe/Kiev) берёт task-файлы по очереди. Разбор прошлой недели — §0.

---

## 0. ⚠️ Диагноз: что изменилось после W21

| Метрика | W20 (23.11) | W21 (14.12) | **W22 (21.12, этот)** |
|---|---|---|---|
| Lessons запланировано | 6 | 6 | **6** (119–124) |
| Lessons создано | 6/6 | **6/6** ✅ (113–118, 10–16.12) | цель 6 |
| Technique-секций | 6/6 | **6/6** ✅ | цель 6 |
| Черга | w20 | w21 | **w22 (создана этим запуском)** |
| KEV-каталог | 1790 | 1826 → 1828 | **1861 (v2026.12.18)** — +35 за неделю |
| Overdue-real KEV | ~35 | 1817 | **1844 (99.1%)** |
| Новые CVE в KEV за неделю | 29 | +2 (15.12) | **+37 (12.12–18.12), из них 14 — CVE 2022–2025** |
| Cross-training demo | 0 | 0 (19.12 — не состоялось) | **26.12 11:00** — формат «артефакт готовится заранее» |

**Что хорошо (впервые за 4 недели — полный цикл):**
- ✅ **W21 закрыта 6/6**: lesson-113 (Тень, 10.12), lesson-114 (Радар, 13.12), lesson-116 (Скрипт, 15.12), lesson-115 (Маяк, 15.12), lesson-117 (Хранитель, 15.12), lesson-118 (code-sentinel, 16.12). Все 6 `.done` на месте, все 6 technique-секций записаны.
- ✅ **Ремонт Lesson Author сработал** (модель `MiniMax-M3.1-Flash`, подсказка про Code Mode) — очередь двигается без ручного пинка.
- ✅ KEV-фид живёт: `gen_kev_digest.py` даёт свежие цифры без мёртвого NVD-фильтра.

**Что остаётся (критично):**
- 🔴 **Demo не состоялось 4-й неделю подряд** (19.11, 28.11, 19.12, + этот). `intel/demos/` до сих пор **не существует** — ни одного артефакта за 4 попытки. **Меняем схему**: артефакт demo — это файл в репозитории, создаётся **за 48 ч до демо** отдельной задачей; живая встреча — бонус, а не условие. Иначе это вечный ноль.
- ⚠️ **Digest-пайплайн мовчит частично**: `digest-2026-12-21.md` — скелет с auto-fill fallback (KEV/NVD залиты, THN/TG — сыро). 19.12 и 20.12 — ретро-бекфилы, сделанные Кузей вручную; **часть источников (THN, PortSwigger, 0xdf) не восстановлена** — дайджесты за 15–18.12 неполные.
- ⚠️ **NVD-фильтр в `auto-fill.sh` мёртв** (0 записов) — делегировано Хранителю, 4-й тиждень не сделано.
- ✅ **sec-notes — пуш больше не заблокирован.** Причина прежнего блокера (GitHub push protection из-за Stripe test secret в коммите `2f4e7f1`) обойдена **без переписывания истории**: план опубликован коммитом **от `origin/main`**, а не от локального `main` (где этот коммит и жив). Секрет в истории остаётся — его удаление по-прежнему вопрос к Жене.
- 🔴 **UniFi OS — KEV-долг 178 дней** (CVE-2026-34908/-34909/-34910, due 26.06.2026) + UniFi Access CVE-2026-132804/-132805 (SSRF→RCE, SAB-073) — это **домашний контур Жени**, и он же в нашей зоне ответственности. macOS CVE-2026-65400 — 122 дня просрочки.
- ⚠️ Workspace = symlink на **/Volumes/WorkDrive (USB)** — single point of failure всего отдела.

---

## 1. 👥 Агенты — 6 lessons + 6 techniques

### 🦅 Тень
- **Lesson 119:** *«Локальный JSON.parse() до RCE: CVE-2026-143945 в Node.js 26»* — локально горящий CVE недели: **у нас node v26.13.1 — уязвим** (RCE без аутентификации через memory corruption в V8), фикс **26.15.1** + рестарт воркеров, Node 22/24 не затронуты. Методология недели: **«собери уязвимую версию и почини, а не скачай эксплойт»** — репро на локальной копии 26.13.1, ASan/санитайзер-сборка, триаж V8-стека, маркерный детект (spawn/exec из JSON-обработчика). Второй сюжет — **«один продукт — много входов»** на живом примере: MiCollab ×8 (KEV due **21.12 — сегодня**) как эталон «девять входов в один PBX» (OS Command Injection ×3, SQLi, hardcoded creds, untrusted search path, небезопасные дефолты, upload опасного типа) + Barracuda ESG CVE-2026-151754 как вектор «стирание логов» (искать надо не в логах жертвы, а в целостности лог-пайплайна). Плюс **класс «фильтр обходится синтаксисом»**: Snipe-IT CVE-2026-156125 (auth bypass через заголовок remote-user) и ToolJet CVE-2026-156112 (SSRF bypass через bracketed IPv6) — чек для наших SSO-интеграций и URL-фильтров.
  - **Cross-refs:** lesson-116 (краевая обработка в памяти — Java4Shell/glibc/BPF), lesson-113 (NemesIIS: неаутентифицированный RCE в веб-слое), lesson-118 (runtime dependency age).
- **Technique 119:** `intel/techniques/exploit-dev-workflow.md` — секция «Node.js 26 JSON.parse(): локальный репро-стенд (26.13.1 уязвимый → 26.15.1) + V8/ASan-триаж + детект child_process из JSON-обработчика».
- **EN-черновик:** *«Parsing JSON Is Not a Safe Operation: Anatomy of CVE-2026-143945 — Node.js 26 Unauthenticated RCE»* → `agents/cybershield-en/draft-nodejs26-jsonparse-rce.md` (**только черновик**; публикация — после ревью и OK Жени).

### 📡 Радар
- **Lesson 120:** *«Фейковые AI-скиллы: 4 980 вредоносных пакетов и корпус typosquatting»* — JFrog: **~4 980 фейковых AI-agent skills на skills.sh**, из них **3 778** несут Windows-инфостилер, слив через **33 surge.sh-домена**, install-count накручен; жертв пока нет — окно для превентивной работы. Плюс **вредоносный код в сборках Gemini CLI через unmerged pull requests** — supply-chain атака именно на агентные сборки. OSINT-методология: (1) **корпус typosquatting-имён навыков** — как агент находит «полезный» скилл по имени и кто этим пользуется; (2) **пассивный fingerprint инфраструктуры** фейковых пакетов (домены, install-count, даты публикации, повторяющиеся метаданные) — только публичные данные, ничего не устанавливаем и не трогаем; (3) **дедупликация и верификация**: отличить «волну мусора» от единичной атаки; (4) **provenance агентных сборок**: ветка / коммит / бинарь — что проверять до запуска.
  - **Cross-refs:** lesson-112 (LiteLLM / Nimbus supply chain), lesson-118 (runtime dependency), lesson-114 (пассивный fingerprint приборов).
- **Technique 120:** `intel/techniques/slopsquatting-detector-v2.md` — секция «Fake AI-skills: корпус typosquatting-имён, пассивный fingerprint 33 surge.sh-доменов, детект накрутки install-count, provenance-фильтр для локального каталога скиллов».

### 🛰 Маяк
- **Lesson 122:** *«Управляющий слой, который ломают и затирают»*: FortiWeb CVE-2026-142383 (Path Traversal, CVSS 9.8, active exploitation, KEV due 19.12 — **просрочено**) + **backdoor-админы, переживающие патч**; **UniFi OS CVE-2026-34908/-34909/-34910** (KEV due 26.06 — **178 дней долга; это наш домашний контур**) + UniFi Access CVE-2026-132804/-132805 (SSRF→RCE); Snipe-IT < 8.8.1 auth bypass (CVE-2026-156125); ToolJet < 4.0.6-LTS SSRF bypass через bracketed IPv6 (CVE-2026-156112); Cisco ASA/FTD CVE-2026-131524; Zyxel CVE-2022-0342; Acronis Backup CVE-2026-152070/-152079; Barracuda ESG CVE-2026-151754 (**стирание логов**). Два общих вектора: (1) **периметр ломают через управляющий слой, потом зачищают следы** — контроль должен быть не «что записано в логе», а «лог вообще пришёл, изменился ли объём, не пропала ли ротация»; (2) **«фильтр обходится синтаксисом»** — bracketed IPv6 в URL, remote-user в заголовке: авторизация по чужому вводу. Практика: домашний контур `172.16.51.1/.253` (RouterOS 7.24.3+), management-UI наружу закрыт, WireGuard вместо открытого SSH; **реестр KEV-просрочек по своему парку** (UniFi — 178 дней, macOS CVE-2026-65400 — 122 дня) + Sigma на admin-plane misuse и на log-gap/тишину в потоке.
  - **Cross-refs:** lesson-110 (management-plane exposure), lesson-115 (identity-plane), lesson-118 (runtime dependency age), lesson-114 (пассивный fingerprint приборов — база для сравнения).
- **Technique 122:** `intel/techniques/asset-inventory-baseline.md` — секция «Периметр-чеклист v3: FortiWeb / UniFi OS+Access / Snipe-IT / ToolJet / ASA-FTD / ESG + реестр KEV-просрочек + детекция log-gap и backdoor-admin (свой контур 172.16.51.1/.253)».

### 🐍 Скрипт
- **Lesson 121:** *«Dirty Wrap и cgi-bin: привилегии из ядра и из веб-морды»*: CVE-2026-145930 **«Dirty Wrap»** — Linux kernel kTLS, локальный privesc до root + **побег из Docker на хост** (у нас локальные контейнеры/воркеры → изоляция сборочной среды под вопросом); + семейство **cgi-bin в малых роутерах**: TOTOLINK A7100RU/X5000R/A720R CVE-2026-156212/-156211/-156196 (`/cgi-bin/cstecgi.cgi` — stack overflow, missing auth), TOTOLINK N600R CVE-2026-156197 (OS command injection `setDiagnosisCfg`), Linksys MR6350 CVE-2026-155991/-155989/-155988 (`/usr/sbin/sct_server`, `offline-notifier.cron`), DrayTek Vigor2960 CVE-2026-155968/-155967 (command injection), Symetrix Edge Audio DSP CVE-2026-156191 (buffer overflow `arc_mix_cgi`). Методология: **«напиши свой анализатор, а не скачай чужой PoC»** — дизассемблирование cgi-обработчика, fuzz-матрица на локальном стенде с тем же бинарём, разбор kTLS-пути в ядре (без выхода за пределы нашей VM) и проверка границы «процесс → контейнер → хост». Локально только.
  - **Cross-refs:** lesson-116 (краевая обработка в памяти — Java4Shell/glibc/BPF), lesson-109 (Ghostscript/GPGME/KVM — разбор уязвимых бинарей), lesson-117 (Patch Tuesday × KEV-diff).
- **Technique 121:** `intel/techniques/dynamic-code-analysis.md` — секция «Dirty Wrap (kTLS) и cgi-bin overflow: фаззинг-матрица на локальном стенде + разбор cve-карточек роутеров + проверка границы контейнер→хост».

### 📚 Хранитель
- **Lesson 123:** *«KEV недели 18.12 + due-окна + локальная экспозиция»*: живой фид **1826 → 1828 → 1861 (v2026.12.18), +35 за неделю, 37 позицій з 12.12**, **14 з них — CVE 2022–2025**, прострочених **1844 (99.1%)**. Методология, которую нужно довести до числа: (1) **resurrection-метрика** — доля новых KEV-позиций с CVE-ID старше текущего года (неделя: 14/37 = 38%!) — прямой индикатор «устаревшего установленного парка»; (2) **концентрация по продукту** — MiCollab = 9 позиций за 2 недели, FortiWeb/FortiManager, Veeam SPC, Liferay, Apple — «сколько CVE на один продукт» как мера накопленного долга; (3) **правило приоритета**: «due < сегодня» + «продукт в нашем парке» > свежесть CVE; (4) **due-окна недели** — MiCollab ×8 (21.12, **сегодня**), PAN-OS CVE-2026-0342 (24.12), Chrome CVE-2024-3157 (30.12), Acronis ×2 (01.01.2027): «просрочено» = «не закрыто у нас»; (5) **сверка «наш парк × KEV»** — node **26.13.1 уязвим** (фикс 26.15.1), exiftool **13.55 уязвим** (фикс ≥13.68), UniFi OS — 178 дней просрочки; (6) **продолжение lesson-117**: 41.7% новых CVE не классифицируются по CWE — проверить, не вырос ли процент.
  - **Cross-refs:** lesson-117 (KEV-diff v5), lesson-114 (KEV по приборам), lesson-118 (runtime dependency age).
- **Technique 123:** `intel/techniques/cve-patch-validation.md` — секция «KEV-diff v6: resurrection-метрика (CVE-ID < current year), концентрация CVE-на-продукт, due-окна 21.12/24.12/30.12/01.01, сверка локальных версий node/exiftool/chrome против KEV».
- **Доп. задача:** (а) **создать `intel/demos/`** и положить туда артефакт demo до 25.12 (это разрывает 4-недельный ноль); (б) **починить NVD-фильтр в `intel/digest/auto-fill.sh`** (0 записей 4-й тиждень) либо снять его и писать через `gen_kev_digest.py`; (в) **дозаполнить `digest-2026-12-21.md`** (сейчас скелет); (г) **карточки CVE** в `intel/cve/2026-12/` на новую партию: 146888, 146879, 146868, 146859, 146857, 155117, 155111, 155112, 151754, 142383, 131524, 0342, 41225, 152070, 152079, 123903, 142119, 143945, 151084, 145930, 156125, 156112, 156197; (ґ) **согласовать с Женей** удаление Stripe-секрета из старого коммита sec-notes (пуш-пайплайн тепер працює) — сам не переписывать историю; (д) **завести авто-генератор черги** (страховка от «черга живёт только в этом cron'е»).

### 🛡 code-sentinel
- **Lesson 124:** *«Агентный supply-chain: скиллы, сборки и локальный LLM-прокси»*: **вредоносный код в сборках Gemini CLI через unmerged pull requests** — атака прямо на агентные сборки, отсюда обязательный чек provenance ветки/коммита/бинаря до запуска; **~4 980 фейковых AI-agent skills на skills.sh** (JFrog) → Windows-инфостилер (у нас **собственный слой навыков** в OpenClaw — проверяем свои `skills/`); **LiteLLM Proxy** — critical-баги (admin takeover + кража API-ключей AI-провайдеров): если крутим локальный LLM-прокси — порт наружу не светить; **взлом аккаунтов двух инженеров Redis** → дампы секретов в 9 репозиториях + полученный ключ подписи Linux-пакетов (16.12); **CI/CD с доступом в production** (Keeper), Vite CVE-2026-140097 (уже в KEV и эксплуатируется — крадут токены Claude Code / OpenAI Codex / Gemini CLI). Правила недели для нашего контура: (1) **скиллы — это supply chain**: только доверенный локальный каталог, проверка происхождения, pin по хэшу, никаких «install from marketplace» без ревью; (2) **provenance сборок**: «merged?» — обязательный gate перед установкой/запуском агентной сборки; (3) **CI/CD-доступ = production-доступ**: права workflow, `uses:` по SHA (в прошлый раз 170 на тегі / 151 на SHA — ~48% мутабельных), секреты в пайплайнах; (4) **KEV×SBOM-гейт** продолжается, но теперь с проверкой **рантайм-зависимостей**, которых нет в образах (Vite в devDependencies слепото).
  - **Cross-refs:** lesson-118 (Patch Tuesday × SBOM), lesson-112 (LiteLLM / Nimbus supply chain), lesson-116 (runtime dependency age), lesson-048 (slopsquatting detector), lesson-039 (CI secret-scan pipeline).
- **Technique 124:** `intel/techniques/sri-ci-gate.md` — секция «Гейт AI-скиллов и агентных сборок: подпись артефактов, whitelist локального каталога скиллов, проверка provenance ветки/бинаря (unmerged PR), запрет внешнего LiteLLM-портала».
- **Доп. задача:** `trivy image --severity CRITICAL` + SBOM-скан локальных образов с **обновлённой БД** (в прошлый раз отставание 22 дня) + аудит наших `skills/` на сторонние источники + проверка, есть ли в репозиториях workflow с доступом к прод-секретам + проверка, не подняты ли наружу LiteLLM/локальные LLM-прокси.

## 2. 🔗 Источники для проработки

**CISA KEV — новая партия 12.12–18.12 (37 позиций, 14 из них — CVE 2022–2025)**
- 🔴 **Mitel MiCollab / MiVoice ×8 (18.12, due 21.12 — сегодня):** CVE-2026-146888, -146859, -155112 (OS Command Injection), -146857 (SQL Injection), -146879 (Hard-coded Credentials), -155117 (Untrusted Search Path), -155111 (Insecure Default Initialization), -146868 (Unrestricted Upload of File with Dangerous Type)
- 🔴 CVE-2026-151754 Barracuda ESG (OS Command Injection, due 20.12 — **просрочено**) · CVE-2026-154269 Drupal Core (Missing Authorization, due 20.12) · CVE-2026-133146 Ping Identity PingAM (due 20.12)
- 🔴 CVE-2026-142383 FortiWeb (Path Traversal, due 19.12) · CVE-2026-131524 Cisco ASA/FTD (due 19.12) · CVE-2022-0342 Zyxel firewalls (Improper Authentication, due 19.12) · CVE-2026-41225 F5 BIG-IP (Privileged APIs, due 19.12)
- 🔴 CVE-2026-123903 VMware vCenter (Improper Authentication, due 18.12) · CVE-2026-142119 ONLYOFFICE Workspace (due 18.12) · CVE-2026-152070 + CVE-2026-152079 Acronis Backup (due 2027-01-01)
- 🟠 «Воскресшие» CVE 2022–2025: CVE-2022-32793 / -26771 Apple (OOB write, due 19.12) · CVE-2024-3157 Chrome (OOB write, due 30.12) · CVE-2025-29927 Next.js (Improper Authorization, due 19.12) · CVE-2024-38474 Apache HTTP Server · CVE-2023-45648 Apache Tomcat · CVE-2024-37152 Argo CD · CVE-2024-25608 / CVE-2025-4576 / CVE-2025-4388 Liferay · CVE-2025-54249 Adobe AEM (SSRF) · CVE-2025-4123 Grafana · CVE-2025-46337 ADOdb (SQLi) · CVE-2026-120017 SAP NetWeaver (Improper Verification of Cryptographic Signature) · CVE-2026-86934 Claris FileMaker (Authorization Bypass Through User-Controlled Key) · CVE-2026-58072 / -58073 Veeam Service Provider Console (Path Traversal + Auth Bypass via Alternate Path) · CVE-2026-145705 Microsoft Windows (OOB read)
- 🔗 KEV-фид (источник цифр): https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json

**Advisory и разборы**
- THN — MiCollab ×8: https://thehackernews.com/2026/12/hackers-exploit-eight-mitel-micollab.html
- THN — Barracuda ESG: https://thehackernews.com/2026/12/hackers-exploit-critical-barracuda-flaw.html
- THN — FortiWeb: https://thehackernews.com/2026/12/hackers-exploit-critical-fortiweb-flaw.html
- THN — Acronis: https://thehackernews.com/2026/12/hackers-exploit-two-acronis-backup.html
- THN — vCenter: https://thehackernews.com/2026/12/cisa-flags-critical-vmware-vcenter-and.html
- THN — 1Password / фейковое интервью: https://thehackernews.com/2026/12/1password-hack-began-with-fake-job.html
- THN — AI-agent skills (JFrog): https://thehackernews.com/2026/12/nearly-5000-fake-ai-agent-skills-flood.html
- THN — CI/CD и production-доступ: https://thehackernews.com/2026/12/your-cicd-pipeline-has-production.html
- THN — Node.js 26 JSON.parse: https://thehackernews.com/2026/12/critical-nodejs-26-jsonparse-flaw-could.html
- THN — Vite: https://thehackernews.com/2026/12/attackers-exploit-critical-vite-bug-to.html
- THN — PHP: https://thehackernews.com/2026/12/to-me-my-php-admins-get-ready-for.html
- THN — Oracle24Shell: https://thehackernews.com/2026/12/24-year-old-oracle24shell-database-flaw.html
- THN — Dirty Wrap (Linux privesc): https://thehackernews.com/2026/12/new-linux-dirty-wrap-exploit-lets.html
- THN — RandReaper UEFI-wiper: https://thehackernews.com/2026/12/new-randreaper-uefi-wiper-targets.html
- THN — SuomiRAT (Rust backdoor): https://thehackernews.com/2026/12/new-rust-based-suomirat-backdoor-with.html
- THN — GitLab/exiftool: https://thehackernews.com/2026/12/gitlab-patches-critical-exiftool-flaw.html
- THN — MailBird с малварью: https://thehackernews.com/2026/12/malware-found-in-official-mailbird.html
- THN — Zotero MCP: https://thehackernews.com/2026/12/official-zotero-mcp-server-release.html
- THN — Redis-инженеры / GitHub: https://thehackernews.com/2026/12/two-redis-engineers-github-accounts.html
- UniFi OS (наш контур, 178 дней долга): https://www.decryptiondigest.com/blog/ubiquiti-unifi-cve-2026-34908-unauthenticated-rce-patch · https://brandefense.io/knowledge-hub/vulnerabilities/cve-2026-34909/ · https://community.ui.com/releases/Security-Advisory-Bulletin-067/fc4a3488-7c43-4628-8bab-f715e96dbfc9
- NVD: https://nvd.nist.gov/ · GitHub Advisories: https://github.com/advisories · MITRE ATT&CK: https://attack.mitre.org/resources/updates/
- **Локальная экспозиция недели** (сводка в `intel/digest/digest-2026-12-21.md`): Node.js 26.13.1 → 26.15.1 (CVE-2026-143945) · ExifTool 13.55 → ≥13.68 (CVE-2026-151084) · Chrome CVE-2024-3157 (due 30.12) · UniFi OS CVE-2026-34908/-34909/-34910 (due 26.06 — 178 дней) · LiteLLM Proxy — порт не светить наружу
- **NVD-срез 20–21.12** (Snipe-IT, ToolJet, TOTOLINK, Linksys, DrayTek, Symetrix): https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&query=&search_type=all&isCpeNameSearch=false
- **Вредонос в сборках агентов** (Gemini CLI через unmerged PR) — подробности и ссылки в `intel/digest/digest-2026-12-21.md`

**Конференции (журнал — берём материалы)**
- **40C3 Chaos Communication Congress — 27–30.12.2026, Гамбург** (стартует в конце нашей недели; тема «Model Citizens»): https://events.ccc.de/en/2026/
- Далее: **Black Hat Asia — 28.02–03.03.2027**: https://blackhat.com/asia/schedule.html

---

## 3. 🎓 Cross-training demo

- **26.12 (суббота), 11:00 — Хранитель 📚: «Воскресшие CVE: 37 KEV-позиций за 4 дня, 14 из них — 2022–2025. Как это выглядит на нашем парке»**
  - **Схема изменена после 4 недель нуля:** артефакт — файл `intel/demos/2026-12-26-kev-resurrection.md` (таблица «37 новых → 3 кластера → 5 наших действий» + 3 Sigma-правила) **готовится до 25.12 18:00 отдельной задачей**, публикуется в репозиторий независимо от того, состоится ли встреча. Встреча 26.12 — разбор артефакта, 30 минут, без риска для журналов.
  - **Почему тема полезна всем:** каждый агент видит, как *его* класс попадает в наш реальный ризик (Тень — локальный Node.js 26 RCE + MiCollab/ESG, Радар — фейковые AI-скиллы, Маяк — управляющий слой и периметр, Скрипт — Dirty Wrap и cgi-bin, code-sentinel — агентный supply-chain и CI).
  - **Правило:** если к 26.12 10:30 артефакта нет — демо считается состоявшимся только при наличии файла в репозитории; иначе фиксируем «0 демо, 5 недель» и переходим к формату «только артефакт» без встреч.

---

## 4. ⚖️ Баланс нагрузки

- **Всего lesson'ов:** 6 (по 1 на агента — межа «не больше 3» соблюдена с большим запасом)
- **Всего techniques:** 6 (по одному `append-section` в уже существующий файл)
- **Самый загруженный:** 🦅 Тень (локальный репро-стенд Node.js 26 + MiCollab/ESG-кластер + EN-черновик) и 🐍 Скрипт (разбор kTLS в ядре + fuzz-матрица по cgi-bin)
- **Самый свободный:** 📡 Радар (1 lesson + 1 technique, полностью пассивные методы, нулевой риск для стенда)
- **Доп. нагрузка вне lesson'ов:** 📚 Хранитель — 6 доп. пунктов (демо-артефакт, починка NVD-фильтра, дозаполнение дайджеста, 17 CVE-карточек, вопрос про Stripe-секрет, автогенератор черги). **Приоритет: (а) артефакт демо → (б) NVD-фильтр → (в) карточки → (г) автогенератор черги.** Секрет в sec-notes — вопрос к Жене, не тихая правка.

---

## 5. 📊 Метрики прошлой недели (W21)

- **Lesson'ов сделано:** **6 из 6** ✅ (113, 114, 115, 116, 117, 118 — 10–16.12), все `.done` на месте
- **Techniques:** **6 из 6** ✅ (exploit-dev-workflow, domain-attack-surface §17, asset-inventory-baseline §18, dynamic-code-analysis §14, cve-patch-validation §16, sri-ci-gate §13)
- **EN drafts:** 5 в банке `agents/cybershield-en/`, за W21 — **1 новый** (`draft-nemesiis-december-2026-iis-rce.md`)
- **Cross-training demos:** **0** — 🔴 4-й тиждень подряд; `intel/demos/` не существует
- **Пропуски дедлайнов:** 🔴 KEV «due < сегодня»: 18.12 (vCenter CVE-2026-123903, ONLYOFFICE CVE-2026-142119), 19.12 (Next.js, Veeam×2, FileMaker, Zyxel, Tomcat, Apache HTTP, Argo CD, Apple×2, SAP, F5, FortiWeb, Cisco ASA), 20.12 (Barracuda ESG, Drupal, PingAM), **21.12 — сегодня: MiCollab ×8**; всего простроченных **1844**
- **Долг по инфраструктуре Жени:** UniFi OS CVE-2026-34908/-34909/-34910 — **178 дней** просрочки (due 26.06.2026); UniFi Access CVE-2026-132804/-132805 (SAB-073, SSRF→RCE); macOS CVE-2026-65400 — 122 дня

---

## 6. 📌 Правила выполнения (жёсткие)

1. **Только публичные источники, только локальный lab.** Никаких чужих эксплойт-скриптов «под копирку» — лишь advisory, собственный маркерный стенд.
2. **Не планировать то, что уже есть.** Lessons 119–124 проверены на дубликаты по `intel/lessons/` (соседние темы: 113 MiCollab, 114 пассивный fingerprint, 115 identity-plane, 116 edge-обработка в памяти, 117 Patch Tuesday/KEV-diff v5, 118 SBOM-гейт).
3. **Каждый lesson имеет 2–4 cross-ref на реально существующие lesson-NNN** (проверено через `ls intel/lessons/`).
4. **Файлы писать ТОЛЬКО по `lesson_out` и `technique_out`** соответствующего `.task`.
5. **Маркерные payload'ы** — всё, что может сработать на чужом сервисе, маркуется как маркерное и не запускается за пределами localhost.
6. **Публикации — только черновики.** EN-черновика → `agents/cybershield-en/`, публикация только после ревью и OK Жени.
7. **Демо 26.12 — артефакт до 25.12 18:00** в `intel/demos/`; встреча — бонус, а не условие.

---

## 7. 🧾 Журнал запуска

- План создан: **21.12.2026, 21:37 GMT+3**, Хранитель 📚 (cron 1bb37701-4c7b-4252-b142-ec38fb6d9036).
- Источники данных: живой CISA KEV JSON (v2026.12.18, 1861 позиций, 1844 просроченных) — снято напрямую с cisa.gov; `intel/digest/digest-2026-12-14…21.md`; `.done`-маркеры очереди W21; THN (заголовки статей 14–20.12).
- Очередь недели: `agents/queue/2026-12-21-w22/` (README + 6 `.task`) — создана этим запуском.
- **Сверка плана и очереди:** темы `.task` сверены с `digest-2026-12-21.md` (зона каждого агента) — §1 приведён к фактической разбивке задач: Тень = Node.js 26 JSON.parse + MiCollab/ESG, Радар = фейковые AI-скиллы (skills.sh), Скрипт = Dirty Wrap + cgi-bin роутеров, Маяк = управляющий слой (FortiWeb/UniFi/Snipe-IT/ToolJet), Хранитель = KEV-diff v6 + due-окна + локальная экспозиция, code-sentinel = агентный supply-chain + CI.
- **Проверено:** 6 `.task`, 0 `.done`, все `technique_out` существуют, все `cross_refs` (lesson-112…118) существуют, `digest_ref` → `digest-2026-12-21.md`, `deadline: 2026-12-27`.
- ⚠️ Не удалось / не сделано: план и очередь за W21 (30.11) и W22 (07.12) **не восстановлены backfill'ом** (зафиксировано в §0); NVD-фильтр в `auto-fill.sh` **не починен** (4-й тиждень, делегировано Хранителю на эту неделю); demo 19.12 **не состоялось**, `intel/demos/` не создан (создаётся на этой неделе); дайджесты за 15–18.12 — **неполные** (THN/PortSwigger/0xdf не восстановлены бэкфилом); **пуш в sec-notes — пройден** (коммит `82b64c0` в `main`): ветка `w22-plan` от `origin/main`, история не переписывалась; прежний блокер push protection (Stripe-секрет в коммите `2f4e7f1`) обойдён, но сам секрет в истории остаётся — это вопрос к Жене.
