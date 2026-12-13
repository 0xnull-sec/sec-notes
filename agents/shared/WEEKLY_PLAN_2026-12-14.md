# Week 21 Plan: 2026-12-14 → 2026-12-20

> **Главная тема недели:** **«Хвиля експлуатації: рекордний Patch Tuesday + KEV, що росте»** — Microsoft Patch Tuesday 08.12 закрив **1 541 CVE (4 zero-days)** — рекорд, а CISA **09.12 одним днем** додала в KEV одразу **F5 BIG-IP APM + Cisco Secure Email Gateway + Linux Kernel BPF + .NET/IIS + WhatsApp** (п'ять різних вендорів — один вектор: **RCE без аутентифікації через динамічно оцінюваний код**). Каталог KEV: **1790 → 1821 (+29 за 17 днів)**, прострочених «реальних» позицій — **1 805**. Тема тижня: не «нові CVE», а **що з цього ми реально закриваємо в своєму маленькому парку**.
> **🆕 Оновлення 13.12 (перевірка перед стартом тижня):** KEV-каталог **v2026.12.11 → 1 826** (+5 за 10–11.12: **TeamCity CVE-2026-136858**, **FortiManager/FortiAnalyzer CVE-2026-147577**, **PAN-OS CVE-2026-0342**, **Windows CVE-2026-105519**, **Vite CVE-2026-140097**). Прострочених — **1 817** (було 1 805). Три нові позиції мають **due 13.12 (сьогодні)**: TeamCity, FortiManager, Windows path-equivalence; Vite — **due 14.12**. Тиждень відкривається не «новими CVE», а **чергою прострочень, яка вже доганяє нас**. Згенеровано свіжий digest `intel/digest/digest-2026-12-13.md` (скрипт `intel/digest/gen_kev_digest.py`) — усі 5 task'ів переведені на нього.
> **Главный CVE/событие:** 🆕 **CVE-2026-147577 Fortinet FortiManager/FortiAnalyzer — Improper Authentication (KEV 10.12, due 13.12)** + **CVE-2026-136858 JetBrains TeamCity — Authorization Bypass Through User-Controlled Key (KEV 10.12, due 13.12)** + **CVE-2026-105519 Windows — Improper Resolution of Path Equivalence (KEV 10.12, due 13.12)** — три «due сьогодні». 🔴 **CVE-2026-142748 «NemesIIS»** — unauth RCE в ASP.NET на .NET Framework (CVSS 9.8, спрацьовує **одним HTTP-запитом**; зачіпає **IIS та RD Gateway**), патч 08.12, KEV 09.12 (**due 12.12**), активна експлуатація. 🔴 **CVE-2026-145717 F5 BIG-IP APM** (CVSS 9.8, dynamic eval, KEV 09.12). 🔴 **CVE-2026-139934 Azure APIM** (9.8, actively exploited) + **CVE-2026-145693 Exchange Server** (9.3, actively exploited, **due сьогодні 10.12**). 🔴 **CVE-2026-133323 Mitel MiCollab** (CVSS 10.0, unauth **blind command injection** через параметр AWV, KEV 25.11 — **прострочений**).

**Автор:** Хранитель 📚 (cron 1bb37701-4c7b-4252-b142-ec38fb6d9036).
**Дедлайн тижня:** неділя 20.12.2026 18:00 GMT+3.
**Статус:** план **виконуваний** — черга `agents/queue/2026-12-14-w21/` створена (6 `.task`), daily cron «📚 Lesson Author» (09:20 Europe/Kiev) забирає task-файли по черзі. Розбір попереднього тижня — §0.
**🔧 Ремонт 13.12:** «📚 Lesson Author» падав **`error (6x)`**, «📚 Learning Progress Check» — **`error (3x)`**. Причина: у job-ів був зафіксований **`minimax-portal/MiniMax-M2.7`, який не зареєстрований** у `models.providers` (`model_not_found`), а fallback-и падали на `ENOTFOUND api.minimax.io`. Переведено на **`minimax-portal/MiniMax-M3.1-Flash`** (`openclaw cron edit <id> --model …`), перевірку запуску виконано вручну. **До цього черга стояла 3 дні з 1/6 виконаних.** ✅ **Фікс підтверджено о 20:16:** після перезапуску Lesson Author повністю відпрацював задачу 02.radar — створив **lesson-114** (Радар, 60 КБ, усі секції: Мета / Що сталось / Розбір / ATT&CK / Sigma+Suricata / Лабораторія / Cross-refs / Висновок / Джерела), **секцію 17** у `domain-attack-surface.md` (44 КБ) і маркер `02.radar.done`. **Цикл «черга → 1 lesson + 1 technique → .done» відновлено** — черга рухається. Створено генератор digest'ів `intel/digest/gen_kev_digest.py` — дайджест більше не залежить від мертвого NVD-фільтра.

---

## 0. ⚠️ Діагноз: що змінилось після W20

| Метрика | W19 (16.11) | W20 (23.11) | **W21 (14.12, цей)** |
|---|---|---|---|
| Lessons заплановано | 6 | 6 | **6** (113–118) |
| Lessons створено | 6/6 | **6/6** (107–112, 23–25.11) | ціль 6 |
| Digest за тиждень | ✅ 16.11 повний | ⚠️ лише 23.11 (скелет) | ❌ **28.11–09.12 порожньо**; 10.12 — сировина є, наповнення ще ні |
| Черга | w19 | w20 | **w21 (створено цим запуском)** |
| KEV-каталог | 1781 | 1790 (20.11) | **1821 (09.12)** — +29 |
| Overdue-real KEV | ~35 | ~35 | **1 805** (added ≥14 днів, due < 10.12) |
| Cross-training demo | 0 | 0 (перенесено 28.11) | **19.12 11:00** — новий формат (30 хв + 1 артефакт) |

**Що добре:**
- ✅ W20 — **6/6 lessons (107–112)**, 6 technique-секцій, усі `.done` на місці (23–25.11). Механізм «черга → 1 lesson + 1 technique → `.done`» працює без збоїв.
- ✅ Банк EN-чернеток росте: 4 файли в `agents/cybershield-en/` (останній — `draft-management-plane-rce-support-panels.md`).
- ✅ Методологія KEV-diff (104 → 111) дала реальний цифровий результат: сьогодні рахуємо diff автоматично прямо з `known_exploited_vulnerabilities.json`.

**Що лишається (критично):**
- 🔴 **Пропущено 2 тижні поспіль.** W21 (30.11) і W22 (07.12) — черг не існує (`ls agents/queue/` → остання `2026-11-23-w20`), планів `WEEKLY_PLAN_2026-11-30.md` / `WEEKLY_PLAN_2026-12-07.md` немає. Cron «📚 Weekly Plan» останній раз відпрацьовував 4 дні тому, але **файлу не створив**; Lesson Author — останній запуск 3 дні тому, черга w20 закрита 25.11 (ALL_DONE). **Причина: план і черга живуть тільки в цьому cron'і, автоматичного самогенератора немає.** Ремонт — доп. задача Хранителя (§1, Хранитель-г).
- ⚠️ **Digest-пайплайн мовчить 12 днів поспіль.** Сировина є (`intel/digest/raw/2026-12-10/` — 20 TG-знімків), наповнення — ні (`digest-2026-12-10.md` = скелет). `nvd-critical.json` = 0 записів (фільтр мертвий, перевірено вже тричі). Системна, а не разова прогалина.
- ⚠️ **Demo не відбувається 3 тижні поспіль** (19.11, 28.11 → третій раз). Треба змінити сам формат, а не дату (§3).
- ⚠️ **Хвіст KEV: 1 805 прострочених позицій.** Наш «реальний ризик» — не 29 нових CVE, а старі, які ніхто не закрив. Кластеризація мусить враховувати цей хвіст.
- ⚠️ Workspace = symlink на **/Volumes/WorkDrive (USB)** — single point of failure для всього відділу (перевірити монтування перед кожним запуском).
- 🔴 **ВІДКРИТО 13.12: «Lesson Author» падав 3 дні поспіль через модель, а не через логіку.** У трьох cron-ах (`Lesson Author`, `Learning Progress Check`, `Hakery Biznes publish`) стояв model override **`minimax-portal/MiniMax-M2.7`**, якого **немає** в `models.providers` → `model_not_found`; fallback-и падали на `ENOTFOUND api.minimax.io`. Через це черга W21 стояла з 1/6 три дні. **Виправлено** (див. «Ремонт 13.12» у шапці) + у промпт Lesson Author додано інструкцію про виклик інструментів у Code Mode (`exec(...)` як глобальна функція, **не** `tools.exec(...)`) — інакше агент падає з `ReferenceError: tools is not defined`.
- ⚠️ **sec-notes push заблокований GitHub push protection** — у старому коміті `2f4e7f1` (_posts/2026-07-20-lesson-038-trufflehog-real-findings.md:593) лежить Stripe test secret. План опубліковано окремою гілкою поверх `origin/main` (`4c7cae3`), без переписування історії. **Секрет треба видалити з файлу** — інакше пуш гілки, що містить цей коміт, буде відхилено.
- ⚠️ **Monthly Intel Review** падає з `model idle timeout` (не з model_not_found) — це вже інша проблема (час відповіді), зафіксовано як окремий блокер.

---

## 1. 👥 Агенты — 6 lessons + 6 techniques

### 🦅 Тень
- **Lesson 113:** *«NemesIIS та компанія»: CVE-2026-142748 (ASP.NET/.NET Framework, CVSS 9.8, unauth RCE одним HTTP-запитом, KEV 09.12 due 12.12, активна експлуатація) + CVE-2026-133323 Mitel MiCollab (CVSS 10.0, unauth blind command injection через параметр, який доходить до OS-команди без нейтралізації, KEV 25.11 — **прострочений**) + CVE-2026-132165 Drupal Core RCE + CVE-2026-125160 TYPO3 info disclosure (KEV 30.11, due 14.12)* — спільна риска: **вектор ховається в «службовому» прошарі, який ніхто не аудитує** (IIS-клас, PBX-адмінка AWV, CMS-ядро). NemesIIS — еталон: баг у **ASP.NET на .NET Framework**, тобто зачіпає не «IIS-сервер», а **сам фреймворк**, який живе всюди, де є legacy-.NET; вразливі й **RD Gateway** (термінальний доступ). Локальний lab: **IIS/.NET на localhost** (версії до/після 08.12) + **маркерні payloads** (без «бойових» рядків у публічних сервісах); MiCollab/Drupal/TYPO3 — **аналіз advisory + сигнатурний пошук у власних логах**, без встановлення чужих експлойтів.
  - **Cross-refs:** lesson-107 (ScreenConnect/Idunno/Roller — RCE в адмін-шарі), lesson-112 (Axis/Puppet/LiteLLM + 0xdf Nimbus), lesson-101 (Apache mod_http2 race RCE), lesson-094 (BeyondTrust Armory Castle), lesson-096 (Chrome sandbox escape cluster).
- **Technique 113:** `intel/techniques/exploit-dev-workflow.md` — секція «Unauth RCE-стенд на localhost: IIS/.NET (до/після 08.12) + маркерний payload для MiCollab AWV + валідація CVE-карток за advisory».
- **EN-черновик:** *«NemesIIS: One HTTP Request to RCE — Anatomy of the December 2026 IIS Bug»* → `agents/cybershield-en/` (**лише чернетка**; публікація — тільки після ревїзи та OK Жени).

### 📡 Радар
- **Lesson 114:** *«Пасивний attack-surface для KEV-пристроїв»: Mitel MiCollab, HPE/Juniper Session Smart Conductor, Vates Xen Orchestra, Danfoss AK-SM 800A (3 CVE, два — з 2023 року!), Rejetto HFS, Acronis Backup, Ping Identity PingIDM* — OSINT-методологія: (1) **fingerprint за passively-visible ознаками** (TLS/HTTP-відпечатки, баннери, поведінка відповідей) для пошуку **MiCollab AWV / Session Smart Conductor / Xen Orchestra / AK-SM 800A** у публічному просторі — без активного сканування; (2) **«живий продукт vs мертвий CVE»** — два з трьох Danfoss CVE — 2023 року, тобто вразливий код живе в полі вже три роки; (3) **таймлайн CVE → KEV → публічний PoC** — скільки годин lived CVE до появи PoC (метрика з KEV-дати + дати публікації advisory); (4) **дедуплікація «повідомлень про шахрайство»** від самих шахраїв. Ключова думка: **наш реальний ризик визначається не тим, скільки CVE вийшло, а тим, скільки пристроїв з цим продуктом стоять у публічному інтернеті**.
  - **Cross-refs:** lesson-102 (хвиля фейк-AI-доменів, TypoPrompting), lesson-108 (тиша AI-інфраструктури, ZDR-перевірка), lesson-089 (mass-disclosure OSINT), lesson-052 (supply-chain OSINT), lesson-053 (Coldcard OSINT-методологія).
- **Technique 114:** `intel/techniques/domain-attack-surface.md` — секція «Пасивний fingerprint KEV-пристроїв (MiCollab/Session Smart/XenO/AK-SM) + таймлайн CVE→KEV→PoC + відсічка «мертвих» CVE».

### 🛰 Маяк
- **Lesson 115:** *«Identity-plane, якому довіряють»: CVE-2026-145693 Exchange Server (CVSS 9.3, actively exploited, **due 10.12 — сьогодні**) + CVE-2026-139934 Azure API Management (CVSS 9.8, actively exploited, KEV 04.12 due 07.12 — прострочений) + CVE-2026-80325/80326 Ping Identity PingIDM (неправильний розподіл прав на критичний ресурс, KEV 04.12 due 07.12) + CVE-2026-129243 GeoServer (incorrect authorization) + CVE-2026-133469 Vates Xen Orchestra* — об'єднує: **SSO/API-шар — це «довірений вхід» у нашу інфраструктуру, і саме він найчастіше ламається не через паролі, а через неправильну авторизацію** (permission на критичний ресурс, XML injection, mis-scoped API). Ланцюг: скомпрометований SSO → довіра до perimeter → lateral. Практика: домашній контур **172.16.51.1/.253** (RouterOS 7.24.3+), закрити management-UI наружу, WireGuard замість відкритого SSH; Sigma-правила на misuse admin-plane (auth-burst, доступ до /owa/ та admin-консолей у нетипові години), Sigma на LDAP/SSO-аномалії.
  - **Cross-refs:** lesson-110 (management-plane exposure, vCenter/Expressway/DSM), lesson-105 (Check Point TSGA — IR-кіг), lesson-095 (edge VPN consolidated playbook), lesson-056 (VMware admin-plane triple), lesson-009 (rogue DHCP/DNS).
- **Technique 115:** `intel/techniques/asset-inventory-baseline.md` — секція «Identity-plane exposure-чеклист v2 (Exchange / APIM / PingIDM / GeoServer / XenO / Acronis) + Sigma-правила на admin-plane misuse + домашній контур 172.16.51.1/.253».
- **Доп. задача:** інвентаризація доступного perimeter (що з нашого парку реально торкається зовні), Sigma-правила на misuse admin-plane та на незвичайні SSO-логіни.

### 🐍 Скрипт
- **Lesson 116:** *«Крайова обробка в пам'яті»: CVE-2026-114938 «Java4Shell» (пошкодження пам'яті в accelerated Base64-декодері HotSpot — дефект виникає **до того**, як Java відхилить некоректний padding) + CVE-2026-136270 (glibc, **26-річний** баг, локальний privesc на Ubuntu/Debian) + CVE-2026-52910 (Linux Kernel, **race в reuseport/eBPF**, KEV 09.12 due 12.12) + CVE-2026-61500 (Rejetto HFS, weak PRNG)* — три різні класи, але одна проблема: **дефект на межі «довірений вхід → пам'ять процесу»**. Методологія: **fuzz-корп із маркером** (Base64-декодер: довгий/зламаний padding → ASan-стенд на власній збірці, без кражі чужих payload'ів); **вік коду** (glibc 26 років = аудит «старої» бібліотеки як джерело вразливостей — прямий cross-ref до lesson-093); **race-вектор** (eBPF/reuseport — лише локальний стенд + читання документації, без швидких «експлойт-пакетів» у мережу). Обов'язково: маркувати всі артефакти як «маркерні» (щоб нікто не сприйняв їх як бойові).
  - **Cross-refs:** lesson-109 (Ghostscript/GPGME/KVM — вхід у пам'ять), lesson-103 (Node/MongoDB UAF), lesson-047 (bad-epoll LPE), lesson-093 (bundled dependency age), lesson-010 (pwntools з нуля).
- **Technique 116:** `intel/techniques/dynamic-code-analysis.md` — секція «Base64-декодер fuzz + ASan-harness (Java4Shell-подібний) + eBPF/reuseport race-стенд + age-of-code метрика — все на localhost».

### 📚 Хранитель
- **Lesson 117:** *«Рекордний Patch Tuesday + KEV-diff v5»: 1 541 CVE за 08.12 (4 zero-days) + KEV 1790 → 1821 (+29) + 1 805 прострочених позицій* — методологія, яку треба довести до робочого інструменту: (1) **diff-скрипт по KEV-фиду** (JSON → знімок → точний diff, як у lesson-104/111, але автоматизовано); (2) **кластеризація за вектором, а не за вендором** — цього тижня видно три кластери: **dynamic eval / unauth RCE** (F5 BIG-IP APM, Cisco SEG, .NET/IIS, Apache Axis), **identity-plane** (Exchange, APIM, PingIDM, Acronis) і **старий код** (Danfoss CVE-2023-25914/25915, glibc 26 років, Mitel MiCollab з 2023); (3) **правило пріоритету**: «due < сьогодні» = наш реальний ризик (а не «свіжість CVE»); (4) **termination-методологія** для Patch Tuesday: 1 541 CVE — це насамперед *операційна* задача (що ми реально патчимо з 1 541), а не 1 541 уроків. Обов'язково окремо: **4 zero-days** — розібрати, які з них у KEV (F5 BIG-IP APM, Azure APIM, Exchange, .NET/IIS — так, усі чотири!), а це вже **паттерн «нульовий день = негайний KEV»**.
  - **Cross-refs:** lesson-111 (KEV-diff v4), lesson-104 (KEV-diff v3), lesson-099 (MS Patch Tuesday + SBOM), lesson-092 (KEV triage v2), lesson-100 (patched ≠ fixed), lesson-093 (bundled dependency age).
- **Technique 117:** `intel/techniques/cve-patch-validation.md` — секція «Patch-векторний контроль: 1 541 → 4 zero-day → KEV-overweight; правило 'due < сьогодні = наш ризик'; кластеризація за вектором».
- **Доп. задача:** (а) **полагодити `intel/digest/auto-fill.sh`** — NVD-фільтр не дає жодного запису (0) — третий тиждень поспіль; (б) **закрити digest-прогалину 28.11–09.12** backfill-файлом із наявної сировини `intel/digest/raw/`; (в) **наповнити `digest-2026-12-10.md`** (сировина вже зібрана — 20 TG-знімків); (г) створити картки `intel/cve/2026-12/` (142748, 145717, 139934, 145693, 133323, 132165, 125160, 114938, 136270, 52910, 61500, 120705, 129243, 87887, 80325/80326); (ґ) **закрити системну прогалину з чергами** — або backfill-черга на 30.11/07.12, або автогенерація черги в Lesson Author (зараз черга живе тільки в руках Weekly Plan cron'у); (д) зафіксувати журнал тижня в `intel/lessons/` (lesson-117 вже є носієм).

### 🛡 code-sentinel
- **Lesson 118:** *«Рантайм і залежності, які ми не контролюємо»: .NET Framework CVE-2026-142748 (IIS/ASP.NET) + HotSpot CVE-2026-114938 (Base64-декодер) + glibc CVE-2026-136270 (26 років коду) + GeoServer CVE-2026-120705/129243 + TYPO3 CVE-2026-125160 + Drupal CVE-2026-132165/136716 + Acronis CVE-2026-87887 + MONAI Label CVE-2026-133968 (path traversal у ML-інструменті, KEV 23.11)* — фокус тижня: **базовий образ ≠ «свіжий»**. Правило для нашого CI: кожен компонент у SBOM повинен мати (1) **дату останнього релізу**, (2) **позначку «довтривалі підтримка / EOL»**, (3) **KEV-матч**. Реальні приклади цього тижня: glibc, у якому 26-річний баг, HotSpot з «Java4Shell», .NET Framework, який живе в legacy-сервісах, і ML-інструмент MONAI Label (path traversal у pip-пакеті — тобто KEV вміє заходити в наш AI-стенд). Практика: `syft`/`trivy` по локальних образах, KEV×SBOM-гейт, перевірка, чи немає в нас IIS/.NET/Java-сервісів, LiteLLM/AI-шлюзів і приватного registry, `nuclei -update-templates` під KEV-шаблони.
  - **Cross-refs:** lesson-112 (Axis/Puppet/LiteLLM + 0xdf Nimbus), lesson-106 (Quay/FrankenPHP — фікс живе в залежності), lesson-093 (bundled dependency age gate), lesson-099 (SBOM-diff + KEV×експозиція), lesson-039 (CI secret-scan pipeline), lesson-048 (slopsquatting detector).
- **Technique 118:** `intel/techniques/sri-ci-gate.md` — секція «Patch-Tuesday × SBOM gate: KEV-матч по компонентах + base-image age (glibc 26 років) + dotnet/java runtime baseline + EOL-прапорці».
- **Доп. задача:** `trivy image --severity CRITICAL` по локальним образам + перевірити наявність приватного registry/Harbor/LiteLLM/AI-шлюзу + чи перебудовуються образи на digest-зміну базового образу (FrankenPHP-патерн) + `nuclei -update-templates`.

---

## 2. 🔗 Источники для проработки

**CISA KEV — 34 позиції після 23.11 (каталог v2026.12.11, усього 1 826; прострочених 1 817)**
- 🔴 CVE-2026-142748 Microsoft .NET Framework / IIS («NemesIIS») · CVE-2026-145717 F5 BIG-IP APM (9.8, dynamic eval) · CVE-2026-131530 Cisco Secure Email Gateway (dynamic eval) · CVE-2026-144435 F5 AI Guardrails SSRF · CVE-2026-52910 Linux Kernel BPF reuseport race · CVE-2026-23871 WhatsApp
- 🔴 CVE-2026-139934 Azure API Management (9.8, active) · CVE-2026-145693 Exchange Server (9.3, active, **due 10.12**) · CVE-2026-80325/80326 Ping Identity PingIDM · CVE-2026-87887 Acronis Backup
- 🔴 CVE-2026-133323 Mitel MiCollab (10.0, unauth blind cmd injection) + CVE-2026-133275/133303/133311/133324 MiCollab · CVE-2026-133469 Vates Xen Orchestra · CVE-2026-103406 HPE/Juniper Session Smart Conductor · CVE-2025-41450 + CVE-2023-25914/25915 Danfoss AK-SM 800A (два з 2023!)
- 🆕 **CVE-2026-147577** Fortinet FortiAnalyzer/FortiManager (Improper Authentication, KEV 10.12, **due 13.12**) · **CVE-2026-136858** JetBrains TeamCity (Authorization Bypass Through User-Controlled Key, KEV 10.12, **due 13.12**) · **CVE-2026-105519** Microsoft Windows (Improper Resolution of Path Equivalence, KEV 10.12, **due 13.12**) · **CVE-2026-140097** Vite (Improper Encoding/Escaping of Output, KEV 11.12, due 14.12) · **CVE-2026-0342** Palo Alto PAN-OS (Improper Verification of Cryptographic Signature, KEV 10.12, due 24.12)
- 🟠 CVE-2026-132165 + CVE-2026-136716 Drupal Core · CVE-2026-125160 TYPO3 · CVE-2026-120705 + CVE-2026-129243 GeoServer · CVE-2026-61500 Rejetto HFS (weak PRNG) · CVE-2026-133968 MONAI Label (path traversal)

**Патчі та advisory**
- BleepingComputer — «Microsoft December 2026 Patch Tuesday fixes 1,541 flaws, four zero days»: https://www.bleepingcomputer.com/news/microsoft/microsoft-december-2026-patch-tuesday-fixes-1-541-flaws-four-zero-days/
- Tenable — NemesIIS FAQ: https://www.tenable.com/blog/cve-2026-142748-nemesiis-faq-remote-code-execution-in-microsoft-iis-asp-net-framework
- TrueSec — NemesIIS: https://www.truesec.com/hub/blog/nemesiis-cve-2026-142748-remote-code-execution-vulnerability-in-asp-net
- ZeroPath — MiCollab AWV blind command injection: https://zeropath.com/blog/cve-2026-133323-mitel-micollab-awv-blind-command-injection
- Belgium CCB — MiCollab advisory: https://ccb.belgium.be/advisories/warning-actively-exploited-critical-vulnerabilities-mitel-micollab-patch-immediately
- КEV-фід (джерело цифр): https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json

**Конференції (журнал — беремо матеріали)**
- **Black Hat Europe 2026 — 7–10.12, Амстердам** (третий день аж сьогодні; слайди й відео вже публічні): https://blackhat.com/europe/schedule.html
- Наступні: **Black Hat Asia 28.02–03.03.2027**; **40C3 Chaos Communication Congress — 27–30.12.2026, Гамбург** (тема «Model Citizens»): https://events.ccc.de/en/2026/
- MITRE ATT&CK updates: https://attack.mitre.org/resources/updates/ · GitHub Advisories: https://github.com/advisories · NVD: https://nvd.nist.gov/ · OSV: https://osv.dev/

---

## 3. 🎓 Cross-training demo

- **19.12 (суббота), 11:00 — Хранитель 📚: «Наш реальний ризик за 15 хвилин: KEV-diff + cluster-weighting v6»**
  - **Формат змінено** після трьох невдалих demo (19.11, 28.11): тепер це **30 хвилин + 1 гарантований артефакт** (`intel/demos/2026-12-19-kev-cluster-weight.md`: таблиця «29 нових CVE → 3 кластери → 5 наших дій» + 3 Sigma-правила), а не «жива демонстрація з ризиком для журналів».
  - **Чому тема корисна всім:** кожен агент бачить, як *його* CVE потрапляє в наш реальний ризик (Тень — Mitel/Drupal, Маяк — Exchange/APIM, code-sentinel — glibc/Java, Радар — пристрої в інтернеті, Скрипт — Base64/BPF).
  - **Підготовка:** слайди (5 шт.) розіслати в Telegram **за добу** (18.12), артефакт — в репозиторій до 19.12 10:30.

---

## 4. ⚖️ Баланс нагрузки

- **Всего lesson'ов:** 6 (по 1 на агента — межа «не більше 3» дотримана з великим запасом)
- **Всего techniques:** 6 (по одному `append-section` у вже наявний файл)
- **Самый загруженный:** 🦅 Тень і 🐍 Скрипт (3 CVE-кластери + локальні стенди з нульовим простоєм; у Тені додатково — EN-чернетка)
- **Самый свободный:** 📡 Радар (1 lesson + 1 technique, повністю пасивні методи, без ризику для стенда)
- **Додаткове навантаження поза lesson'ами:** 📚 Хранитель — 6 доп. пунктів (полагодити digest-пайплайн, backfill 12 днів, картки CVE, автогенерація черги, наповнити digest-2026-12-10) — це **2 тижні роботи в одному тижні**; пріоритет: (а) наповнення digest → (б) NVD-фільтр → (в) картки → (ґ) механізм черги.

---

## 5. 📊 Метрики прошлого тижня (оновлено 13.12)

- **Lesson'ов сделано:** 6 из 6 запланированных (107–112, створено 23–25.11) — **але за 2 наступні тижні (30.11, 07.12) — 0 з 6**: черг не створено, планів немає. **Від початку W21: 2/6** — lesson-113 (Тень, 10.12) + **lesson-114 (Радар, 20:16 після ремонту cron'а, разом із technique-секцією 17 і .done)**; решта 4 розбереться з 09:20
- **Techniques:** 6 из 6 (секції в exploit-dev-workflow, osint-shodanx, asset-inventory-baseline, dynamic-code-analysis, cve-impact-rating, sri-ci-gate); **у W21 додано ще 2** — exploit-dev-workflow (10.12, Тень) + **domain-attack-surface §17 (13.12, Радар)**
- **EN drafts:** 4 у банку (`agents/cybershield-en/`), за W20 — 1 новий (`draft-management-plane-rce-support-panels.md`)
- **Cross-training demos:** 0 — **третій тиждень поспіль без демо**
- **Пропуски дедлайнов (оновлено 13.12):** 🆕 У KEV «due сьогодні» — **TeamCity CVE-2026-136858, FortiManager CVE-2026-147577, Windows CVE-2026-105519** (усі due 13.12), **Vite CVE-2026-140097 — due 14.12**; прострочених позицій **1 817**
- **Пропуски дедлайнов:** 🔴 W21 (30.11) і W22 (07.12) — **тижні пропущено повністю**; у KEV **28 позицій прострочені** з 30.11 і раніше, сьогодні (10.12) — «due сьогодні» в Exchange Server CVE-2026-145693; Week Plan cron відпрацював 4 дні тому, але файл плану не створив

---

## 6. 📌 Правила виконання (жорсткі)

1. **Тільки публічні джерела, тільки локальний lab.** Жодних чужих експлойт-скриптів «під копір» — лише advisory, власний маркерний стенд.
2. **Не планувати те, що вже є.** Lessons 113–118 перевірено на дублікати по `intel/lessons/` (107–112 — сусідні теми: management-plane RCE, AI-інфра, crafted-file, KEV-diff).
3. **Кожен lesson має 2–4 cross-ref на реально наявні lesson-NNN** (перевірено через `ls intel/lessons/`).
4. **Файли писати ТІЛЬКИ за `lesson_out` та `technique_out`** з відповідного `.task`.
5. **Маркерні payload'и** — будь-яка школа, що може спрацювати на чужому сервісі, маркується як маркерна і не запускається поза localhost.
6. **Публікації — тільки чернетки.** EN-чернетка → `agents/cybershield-en/`, публікація лише після ревїзи та OK Жени.
7. **Демо 19.12 — артефакт готовий до 10:30**, слайди — за добу.

---

## 7. 🧾 Журнал запуску

- План створено: **10.12.2026, 09:0x GMT+3**, Хранитель 📚 (cron 1bb37701-4c7b-4252-b142-ec38fb6d9036).
- Джерела даних: CISA KEV JSON (v2026.12.09, 1821 позицій), BleepingComputer (Patch Tuesday 1 541), Tenable/TrueSec (NemesIIS), ZeroPath + Belgium CCB (MiCollab), сировина `intel/digest/raw/2026-12-10/` (TG-знімки), `intel/digest/digest-2026-11-23…27`.
- Черга тижня: `agents/queue/2026-12-14-w21/` (README + 6 `.task`), створена цим запуском.
- **Оновлення 13.12.2026, 20:0x GMT+3** (повторний запуск Weekly Plan перед стартом тижня): KEV перевірено живим запитом → **v2026.12.11, 1 826** (+5); згенеровано `intel/digest/digest-2026-12-13.md` (новий скрипт `intel/digest/gen_kev_digest.py`); усі 5 незакритих task'ів переведені на цей digest і доповнені новими CVE; **полагоджено cron'и** «📚 Lesson Author» і «📚 Learning Progress Check» (незареєстрована модель `MiniMax-M2.7` → `MiniMax-M3.1-Flash`).
- ⚠️ Не вдалося/не зроблено: план і черга за W21 (30.11) та W22 (07.12) **не відновлені backfill'ом** — лише зафіксовано як блокер у §0; NVD-фільтр у `auto-fill.sh` не лагоджувався (delegated Хранителю, доп. задача «а»); demo 19.11/28.11 не ретроспективно створювалися.
