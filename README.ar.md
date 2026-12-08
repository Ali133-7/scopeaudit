# منصة ScopeAudit 2.3.2

### متابعة نتائج برنامج المكافآت وتجهيز البلاغات

بعد اكتمال الفحوص، شغّل الأمر التالي على نفس ملف النطاق ونفس مجلد حالة التدقيق. يقرأ التقارير المحلية، ويرتّب الحالات حسب الخطورة والثقة، ويجهّز مسودة Markdown لكل حالة. يبقى الخيار `--watch` في المقدمة ويحدّث القائمة عند تسجيل دليل جديد أو تغيير قرار الباحث. لتوليد القائمة مرة واحدة احذف هذا الخيار.

```bash
audit hunter-review ./scope.json --output-dir ./hunter-reports --watch
```

افتح ملف `index.md` داخل مجلد النطاق الناتج. كل مسودة تتضمن موقع الملاحظة وأدلتها والإصلاح المقترح، مع مساحة لتوثيق الأثر الفعلي قبل إرسال البلاغ بنفسك. إذا اختفى تنبيه، تطلب الأداة إعادة الفحص. تسجّل نجاح التحقق عند توفر نتيجة ناجحة للفحص المرتبط بالحالة أو دليل من أمر `verify` على النسخة اللاحقة. تحتفظ المسودات السابقة بمجلداتها.

لتسجيل حالة البلاغ محليًا، انسخ المعرّف المختصر من القائمة. مثلًا، بعد إرسال البلاغ بنفسك، سجّل رقمه بالأمر التالي مستبدلًا قيم المثال.

```bash
audit hunter-mark ./scope.json 12345678abcd reported --reference BUG-123
```

الحالات المتاحة للباحث هي `open` و`reviewed` و`reported` و`dismissed`. تظل نتيجة الفحص وقرار الباحث ظاهرين كلٌّ على حدة. [تفاصيل المطابقة ومخرجات المراجعة](docs/hunter-review.md).

### جرد الروابط ومراجعة تقارير الأدوات

يعرض `web-crawl` الصفحات التي زارها وعمق كل صفحة، والروابط التي تجاوزت النطاق أو حدّ الطلبات. لتتبّع رابط، أضف مساره إلى `web_live.paths` واجعل `discovery.max_requests` أكبر من عدد صفحات البداية. تُرسل طلبات GET إلى المسارات المعتمدة فقط، وتُحذف قيم الاستعلام قبل الطلب. الأمر مستقل عن مراحل الفحص الأخرى.

```bash
audit web-crawl ./scope.json --depth 2 --output ./inventory.json
```

يفحص Nuclei وجود ترويسة `X-Content-Type-Options` في استجابات ناجحة محفوظة في ملف HAR. سجّل المراجعة على نسخة HAR محلية يصل حجمها إلى 1 MiB. يقرأ المحلّل أسماء الترويسات ويستبعد جسم الاستجابة وقيم الترويسات من مدخلات Nuclei. ويستورد الخيار `--sqlmap` ملف CSV لملخص نتائج سابقة، مع تصفية المسارات وتجاهل الصفوف الموسومة بملاحظة أو بنتيجة إيجابية كاذبة. تحتاج الملاحظات المستوردة إلى مراجعة بشرية.

```bash
python3 deploy/install_nuclei.py
audit web-import ./scope.json --header-har ./responses.har --sqlmap ./results.csv
audit export JOB_ID --format md --output ./review.md
```

يمكن استعمال كل خيار بمفرده. للجمع مع جرد Nmap، حدّد مرحلتي `service_scan` و`web_import` داخل نطاق العمل ثم مرّر ملفّات الأدلة نفسها إلى `workflow-plan` و`workflow-run`. [تفاصيل المدخلات والحدود](docs/web-discovery.md#coverage-inventory-and-offline-evidence).

تراجع المنصة المستودعات المصرّح بها من سطر أوامر Linux. تفحص كود Python وJavaScript وTypeScript، وتبحث عن مؤشرات أسرار في عدة لغات، وتراجع التبعيات وإعدادات Docker وCI ووثائق OpenAPI. ينتج كل تشغيل مكتمل تقارير Markdown وJSON وSARIF 2.1.0. بعد التثبيت، يعمل الإعداد الافتراضي محليًا دون مفتاح API أو اتصال بالشبكة.

[English](README.md) · [منهجية الفحص والأدلة](docs/methodology.md) · [دليل اكتشاف الروابط](docs/web-discovery.md) · [دليل محرك التشغيل](docs/workflow.md) · [دليل جرد خدمات TCP](docs/services.md) · [دليل فحص الويب المباشر](docs/web-live.md) · [دليل المساعد التلقائي](docs/autonomous.md) · [اختيار الأدوات وتراخيصها وضوابط ASVS](docs/tools.md) · [سجل التحقق](docs/verification.md) · [سجل التغييرات](CHANGELOG.md)

[تجربة VPS الفعلية على `testphp.vulnweb.com` بتاريخ 2026-12-04](example-results-vulnweb-20261204/RESULTS.md) تحفظ النطاق وخطة مسارين وتقارير JSON وMarkdown وSARIF. ظهر المنفذان 80 و443 بحالة `filtered`، ولم تستجب الخدمة من VPS؛ لذا لم يثبت هذا التشغيل وجود ثغرة حية.

يفحص `audit target-check ./scope.json --output ./connectivity.json` تطابق عنوان DNS الحالي مع عنوان IPv4 المصرّح به، ويجرّب الاتصال على المنافذ المعتمدة فقط بمحاولات محدودة. عند عدم تطابق العنوان لا يرسل طلب TCP. تُسجَّل المهلة ورفض الاتصال ونجاحه كأدلة اتصال، لا كثغرات. تتوقف مهمة الويب مؤقتًا عند انقطاع الاتصال ويمكن مراجعتها ثم استئنافها بأمر `audit resume JOB_ID`. للموقع التجريبي العام الذي يعمل عبر HTTP، يتيح `web_live.allow_http: true` المنفذ 80 صراحةً من دون إرسال أي رمز دخول. [مثال النطاق](example-results-vulnweb-20261204/connection-scope.json) · [حدود فحص الويب](docs/web-live.md).

## بدء سريع على Ubuntu 24.04

```bash
sudo apt-get update
sudo apt-get install -y python3.12-venv git
git clone https://github.com/Ali133-7/scopeaudit.git
cd scopeaudit
python3.12 -m venv .venv
.venv/bin/python -m pip install --only-binary=:all: --require-hashes -r requirements.lock
.venv/bin/python -m pip check
python3 deploy/install_tools.py
python3 deploy/install_nmap.py
audit() { .venv/bin/python -I ./auditctl --state "$PWD/audit-state" "$@"; }
.venv/bin/python -B examples/run_hunt_demo.py ./hunt-demo
```

يعمل المثال على خدمة محلية مؤقتة فقط. تعرض [الخطة](example-results-hunt/plan.json) و[تقرير النسخة الضعيفة](example-results-hunt/before.md) و[المقارنة](example-results-hunt/comparison.json) ثلاث مراحل وثلاث نتائج عولجت ومسارًا لم يُفحص لأنه يحتاج موافقة دقيقة. لفحص مشروعك، أنشئ نسخة خاصة من [ملف نطاق الصيد المثال](examples/hunt-scope.json)، واستبدل التفويض المنتهي والهدف الدقيق، ثم نفّذ `audit validate` و`audit workflow-plan` و`audit workflow-run`. اقرأ [حدود النطاق والمراحل](docs/workflow.md) قبل فحص هدف حي. لا تضع بيانات دخول حقيقية في ملف النطاق.

## تغطية المنهجيات وفحص ملف ارتباط الجلسة في 2.3

يربط أمر `api-risk-map` وثيقة OpenAPI المحلية المعتمدة والحالات المعلنة بفئات OWASP API Top 10 العشر لعام 2023، وبمجالات WSTG v4.2 الأحد عشر. يعمل الأمر دون اتصال بالهدف، ويعرض حالة كل مجال: غير مفحوص، أو مراجعة يدوية، أو مخطط، أو تنبيه، أو نتيجة غير حاسمة، أو نجاح عيّنة. يرفق معرّفات الأدلة وخطوة مراجعة محددة. يظهر الجدول أيضًا في تقرير `api_auto` بصيغ Markdown وJSON وSARIF. نجاح عيّنة لا يثبت أمان الفئة كلها.

تتحقق حالة `cookie_flags` الاختيارية من `Secure` و`HttpOnly` وقيمة `SameSite` المطلوبة لملف ارتباط جلسة يُذكر اسمه في النطاق وعلى مسار GET دقيق. ترسل طلبًا واحدًا ولا تحفظ قيمة ملف الارتباط، وتترك النتيجة للمراجعة إذا لم يُصدره المسار. أضفت فئات مراجعة يدوية لصلاحيات الحقول والوظائف وأنواع الحقن الأخرى وسلوك التخزين المؤقت. فحوص المتصفح ومنطق العمل والتزامن وSSRF وغيرها تحتاج أدلة وسياقًا خاصًا بالتطبيق. يشرح [دليل المنهجية](docs/methodology.md) المصادر الرسمية وتسلسل العمل.

```bash
audit api-risk-map ./scope.json --repo fixture-api --file openapi.yaml --format md > risk-map.md
audit workflow-run ./scope.json
audit api-risk-map ./scope.json --repo fixture-api --file openapi.yaml \
  --job API_CHILD_ID --format json > risk-map-with-evidence.json
```

[خريطة التغطية التجريبية](example-results-api-workflow/risk-map.md) · [التقرير الموحد](example-results-api-workflow/before.md).

## مراجعة OpenAPI ضمن محرك التشغيل الموحد في 2.2

أضف `api_auto` إلى `workflow.stages` لربط مراجعة OpenAPI المحدودة بجرد Nmap المصرّح به وبالتقرير الموحد. تعرض الخطة بصمة الوثيقة، ومسارات GET الدقيقة، والحالات التجريبية المعلنة، والعمليات المتجاوزة، وعدد الطلبات. إذا لم يظهر منفذ الخدمة مفتوحًا، تُتجاوز مرحلة API بلا طلبات. يحتفظ التقرير بمعرّفات المهام والأدلة وأسباب التخطي والتفسير الاختياري للنموذج، ويصدر بصيغ Markdown وJSON وSARIF. اختر `api_auto` أو `api_test` في سير العمل الواحد لتجنب تكرار الطلبات. وثيقة OpenAPI لا تمنح إذنًا لمسارات جديدة. لا تُنفّذ فحوص SQL وXSS والصلاحيات إلا للحالات التجريبية المملوكة والمحددة مسبقًا في `dynamic.cases`.

```bash
cp examples/api-workflow-scope.json ./my-api-workflow.json
# استبدل التفويض المنتهي، وجذر وثيقة OpenAPI، والهدف والمنفذ والحالات التجريبية المعتمدة.
export SCOPEAUDIT_OWNER_TOKEN='disposable-owner-token'
export SCOPEAUDIT_PEER_TOKEN='disposable-peer-token'
audit validate ./my-api-workflow.json
audit workflow-plan ./my-api-workflow.json
audit workflow-run ./my-api-workflow.json
audit export JOB_ID --format md --output ./review.md
audit export JOB_ID --format json --output ./review.json
audit export JOB_ID --format sarif --output ./review.sarif
```

تستخدم [التجربة المحلية](examples/run_api_workflow_demo.py) خدمة مؤقتة وحالتين قبل الإصلاح وبعده. تعرض [النتائج قبل الإصلاح](example-results-api-workflow/before.md) و[بعده](example-results-api-workflow/after.md) و[الخطة](example-results-api-workflow/plan.json) و[المقارنة](example-results-api-workflow/comparison.json) معالجة سبعة تنبيهات بالفحوص المعتمدة نفسها. هذه نتائج عينات محلية وليست نتائج لهدف عام. راجع [سياسة المراحل](docs/workflow.md) و[حدود المساعد التلقائي](docs/autonomous.md).

## اكتشاف روابط ضمن النطاق في 2.1

تجلب مرحلة `web_discover` صفحات بذور محددة مسبقًا بطلب GET محدود لكل صفحة. تستخرج مسارات الروابط وأسماء معاملات الاستعلام من HTML، وتحذف قيم الاستعلام ومحتوى الاستجابة قبل الحفظ. تنتقل إلى `web_check` فقط المسارات الموجودة أيضًا في قائمة `web_live.paths` الدقيقة. يسجل التقرير الروابط المستبعدة والمسارات التي تحتاج موافقة، ولا يزورها. تعرض الخطة تكلفة طلبات البذور والحد الأعلى للفحوص التالية، ويعرض التقرير عدد الطلبات الفعلي وأسباب التخطي. لا تنفذ المرحلة تخمين نطاقات فرعية أو زحفًا عامًا أو استغلال SQL أو تجاوزًا للحماية. [المنهجية والحدود](docs/web-discovery.md).

```bash
cp examples/hunt-scope.json ./my-hunt.json  # استبدل التفويض المنتهي
audit validate ./my-hunt.json
audit workflow-plan ./my-hunt.json
audit workflow-run ./my-hunt.json
audit status JOB_ID
audit export JOB_ID --format md --output ./hunt-report.md
```

يمكن تشغيل `web-discover-plan` و`web-discover` منفصلين. التجربة الكاملة Nmap ← اكتشاف الروابط ← فحص الويب هي `.venv/bin/python -B examples/run_hunt_demo.py ./hunt-demo`. يمكن إضافة فحوص الكود وAPI كمراحل أخرى بتفويض مستقل داخل ملف النطاق.

## محرك التشغيل المصرّح به في 2.0

اكتب عنوان IP دقيقًا أو اسم نطاق واحدًا في `workflow.target` داخل ملف نطاق ذي تفويض ساري، وحدد المراحل في `workflow.stages`. يعرض `workflow-plan` ترتيب المراحل والمنافذ وعدد طلبات الويب وبصمات الملفات قبل أي حركة شبكة. ينفّذ `workflow-run` فقط المراحل المعلنة: جرد Nmap، وبحث NVD العام الاختياري، وفحص المستودع، واختبارات API المعتمدة، وفحص ويب محدود، واستيراد نتائج Nuclei/ZAP التي يزوّد بها المشغّل. تمرّر نتيجة Nmap إلى البحث العام، وتمنع مرحلة الويب أو API إذا لم يظهر منفذها مفتوحًا. تمرّر أدلة API إلى الاستيراد، ويصدر تقرير واحد مع معرّفات المهام الفرعية وأسباب التخطي. ارتباط نتيجتين بمسار واحد لا يؤكد أنهما الثغرة نفسها.

```bash
cp examples/workflow-scope.json ./my-workflow.json
# عدّل مرجع التفويض ومدته والهدف والمنافذ والمسارات المعتمدة.
audit validate ./my-workflow.json
audit workflow-plan ./my-workflow.json --target 127.0.0.1 --urls ./approved-urls.txt
audit workflow-run ./my-workflow.json --target 127.0.0.1 --urls ./approved-urls.txt
audit status JOB_ID
audit stop JOB_ID
audit resume JOB_ID
audit export JOB_ID --format md --output ./review.md
audit export JOB_ID --format json --output ./review.json
audit export JOB_ID --format sarif --output ./review.sarif
```

التفويض في المثال منتهي ويجب استبداله. يدعم اسم النطاق مراحل الويب وAPI، بينما يتطلب Nmap عنوان IPv4 دقيقًا. لا يبدأ بحث NVD الخارجي إلا عند اختيار `service_research` وضبط `online_research` على `true`. ملفات Nuclei/ZAP بيانات مستوردة؛ لا يشغّلها المحرك. جرّب المسار على الحلقة المحلية: `.venv/bin/python -B examples/run_workflow_demo.py ./workflow-demo`. [خطة المثال](example-results-workflow/plan.json) · [تقرير Markdown](example-results-workflow/report.md) · [تقرير JSON](example-results-workflow/report.json) · [تقرير SARIF](example-results-workflow/report.sarif). يمكن تشغيل الفحوص والتقارير دون نموذج ذكاء اصطناعي، ولا يقرر النموذج الأدوات أو نطاق التنفيذ.

## جرد الخدمات والمراجع العامة في 1.9

يعرض `service-plan` عناوين IPv4 ومنافذ TCP وطرق الفحص الدقيقة قبل أي اتصال. يشغّل `service-scan` نسخة Nmap مثبتة بصورة منفصلة: يبدأ باتصال TCP، ثم يمكنه جمع بصمة إصدار خفيفة للمنافذ المفتوحة فقط. يسجل حالة المنفذ واسم الخدمة والمنتج والإصدار وCPE ومعرّف الدليل، ويقترح فحصًا تاليًا مناسبًا من دون تشغيله تلقائيًا. يقبل `service-import` ملف XML موجودًا ويستبعد المضيفين والمنافذ خارج النطاق. يبحث `service-research --online` اختياريًا في NVD باستخدام CPE عامة فقط؛ لا يرسل عنوان الهدف أو كودًا خاصًا. تطابق CVE **مرشّح منخفض الثقة**، وليس إثبات ثغرة، ويحتاج تدقيق إصدار الحزمة ونشرة المورّد. Nmap ليس ضمن الحزمة Apache-2.0 وله ترخيص NPSL مستقل.

```bash
# انسخ examples/service-scope.json وضع التفويض الحقيقي والعناوين والمنافذ المعتمدة.
python3 -B deploy/install_nmap.py  # تثبيت اختياري بإصدارات مثبتة على Ubuntu
audit validate ./service-scope.json
audit service-plan ./service-scope.json
audit service-scan ./service-scope.json
audit status SERVICE_JOB_ID
audit export SERVICE_JOB_ID --format md --output ./services.md
audit service-research SERVICE_JOB_ID --online
audit export RESEARCH_JOB_ID --format sarif --output ./candidates.sarif
```

يقبل الإصدار الحالي عناوين IPv4 حرفية ومنافذ TCP مصرحًا بها، ولا يوسّع CIDR أو أسماء نطاقات. قد يرسل كشف الإصدار عدة طلبات خاصة بالخدمة، وقد يشغّل Nmap سكربتات فئة `version` تلقائيًا؛ لا يختار التطبيق سكربتات NSE إضافية. [تفاصيل الحدود والمنهجية والترخيص](docs/services.md). شغّل `python3 -B examples/run_service_demo.py ./my-service-demo` لتجربة خدمة loopback حقيقية ثم استيراد XML **اصطناعي موسوم بوضوح**. [تقرير الفحص المحلي](example-results-services/live.md) · [الاستيراد الاصطناعي](example-results-services/synthetic-import.md) · [مرشّحات NVD للمدخل الاصطناعي](example-results-services/research.md).

## فائدة عملية للباحث المصرّح له في 1.8

يمكن تشغيل `web-check-plan` على قائمة روابط يزوّدها المستخدم لفرز المسارات المسموح بها من دون اتصال بالشبكة. يشغّل `web-check` بعدها طلبات GET فقط إلى المضيف والمسارات المحددة حرفيًا في `web_live`، ويتحقق من وجود أسماء ترويسات أمنية مطلوبة، ويختبر انعكاس وسم HTML غير تنفيذي في معاملين غير حساسين كحد أقصى لكل مسار. ظهور الوسم خامًا **مؤشر يحتاج مراجعة** ولا يثبت XSS. لا يعيد استعمال قيم المعاملات من القائمة. حدود التنفيذ: 50 طلبًا كحد أقصى، 500 ميلي ثانية على الأقل بين الطلبات، منع التحويلات ووكيل البيئة، وحد حجم الاستجابة 64 KiB. يتوقف بلا إعادة محاولة عند حد المعدل أو الرفض أو تحدي الحماية أو خطأ الخدمة. لا يكشف هذا المسار تلقائيًا حقن SQL أو عيوب الصلاحيات ومنطق الأعمال في أي هدف عشوائي.

```bash
# انسخ مثال النطاق، وحدد تفويضًا حقيقيًا ساريًا ومسارات دقيقة.
export SCOPEAUDIT_OWNER_TOKEN='رمز-حساب-اختبار-مؤقت'
audit validate ./web-live-scope.json
audit web-check-plan ./web-live-scope.json --urls ./approved-urls.txt
audit web-check ./web-live-scope.json --urls ./approved-urls.txt
audit status JOB_ID
audit export JOB_ID --format md --output ./web-review.md
audit export JOB_ID --format json --output ./web-review.json
audit export JOB_ID --format sarif --output ./web-review.sarif
audit resume JOB_ID  # بعد مراجعة سبب الانقطاع أو التوقف
```

يوضح [الدليل](docs/web-live.md) حقول النطاق ومعاني النتائج وتشخيص الأخطاء. يشغّل `python3 -B examples/run_web_check_demo.py ./my-web-demo` خادمًا محليًا ضعيفًا ثم نسخة مصححة، وينتج تقريرين ومقارنة. احتفظ بملفات `scope.json` و`urls.txt` و`state/` في مجلد خاص. [تقرير قبل الإصلاح](example-results-web-live/before.md) · [بعد الإصلاح](example-results-web-live/after.md) · [المقارنة](example-results-web-live/comparison.json).

## المساعد التلقائي المصرح به في 1.7

يقرأ `auto-plan` وثيقة OpenAPI محلية معتمدة، ثم يختار فقط مسارات GET المحددة حرفيًا في قائمة `autonomous.paths` مع تفويض ساري. ينفذ `auto-audit` فحص ترويسات محدودًا لكل مسار، ويمكنه تشغيل حالات API التجريبية المصرح بها مسبقًا عند تفعيل `include_approved_cases`. يشغّل `--with-static` فحص المستودع أولًا ويعيد معرّفي مهمتين منفصلتين للفحص الساكن وAPI. يحدد التطبيق الأدوات والحالات، بينما يفسر النموذج الاختياري النتائج المرتبطة بالأدلة دون التحكم بالتنفيذ أو تغيير حالتها. تعرض تقارير Markdown وJSON وSARIF المسارات المتجاوزة وأسبابها وعدد الطلبات والأدلة وملاحظات النموذج.

يقيّد التنفيذ المضيف والمسارات والطلبات، ويفصل بين الطلبات 200 ميلي ثانية على الأقل. لا يتبع التحويلات أو وكيل البيئة، ولا يحفظ رموز الحسابات أو جسم الاستجابة في التقرير. يتوقف بلا إعادة محاولة عند 429 أو 403 غير متوقع أو تحدي حماية معروف أو خطأ خدمة أو جلسة موثقة غير صالحة. تبقى المهمة متوقفة ليقرر المشغّل ما يلزم؛ لا تدور المنصة بين هويات أو تحاول تجاوز WAF أو تزحف روابط عشوائية. وثيقة OpenAPI مصدر جرد وليست تفويضًا حيًا. [تفاصيل الإعداد والتشغيل](docs/autonomous.md).

```bash
# انسخ examples/auto-scope.json وضع مرجع إذن فعليًا وفترة سارية.
audit validate ./auto-scope.json
audit auto-plan ./auto-scope.json
audit auto-audit ./auto-scope.json --with-static
audit status API_JOB_ID
audit export API_JOB_ID --format md --output ./auto-review.md
```

يشغّل `python3 examples/run_auto_demo.py ./new-auto-demo` تجربة loopback للفحص الساكن وAPI ثم يعيدها بعد إصلاح تجريبي. [الخطة](example-results-auto-17/plan.json) · [التقرير قبل الإصلاح](example-results-auto-17/before-api.md) · [بعد الإصلاح](example-results-auto-17/after-api.md) · [المقارنة](example-results-auto-17/comparison.json).

تبقى مجموعة حالات API التجريبية المحددة متاحة للوصول ومؤشرات SQL وHTML: [تقرير 1.7 قبل الإصلاح](example-results-api-17/before.md) · [بعده](example-results-api-17/after.md) · [التغطية](example-results-api-17/coverage-after.json). تدخل هذه الحالات في التشغيل التلقائي فقط عند تحديدها في `dynamic.cases` وتفعيل `include_approved_cases`.

للتشغيل الدوري على VPS، ثبّت المؤقت الاختياري `scopeaudit-auto.timer` بعد إعداد تفويض حقيقي. يستأنف أمر `auto-cycle` الانقطاع، ويترك المهمة المتوقفة بسبب الحماية دون طلبات جديدة في الجولات اللاحقة. [إعداد systemd](docs/autonomous.md#optional-vps-schedule).

## ما يغطيه الإصدار 1.6

يشغّل `api-test` حالات محددة على بيانات تجريبية مصرح بها: صلاحية مالك الكائن وحساب ثانٍ، والوصول المجهول، ومؤشر SQL في معامل URL أو JSON، وعرض HTML مخزّن مع تنظيفه، وانعكاس وسم HTML غير تنفيذي، ووجود أسماء ترويسات أمنية مطلوبة. يعرض `audit test-catalog` تكلفة الطلبات وفئات المراجعة البشرية. تظهر الحالات التي تحتاج سياق التطبيق، ومنها CSRF وDOM XSS وSSRF والرفع ومنطق الأعمال والسباقات وحدود الموارد، بحالة `manual_required` في تغطية OpenAPI؛ لا ترسل هذه الحالة أي طلب ولا تنتج دليل أداة. وجود الترويسة لا يثبت صحة قيمتها أو حماية المتصفح. راجع [دليل الحالات والتغطية](docs/dynamic-coverage.md).

```bash
audit test-catalog
python3 examples/run_api_demo.py ./new-api-demo
```

[تقرير المثال قبل الإصلاح](example-results-api-16/before.md) · [بعد الإصلاح](example-results-api-16/after.md) · [التغطية](example-results-api-16/coverage-after.json) · [المقارنة](example-results-api-16/comparison.json).

## اختبارات API فعلية ومحدودة في 1.5

يدعم `api-test` فحص وصول حسابين إلى كائن تجريبي، ومؤشر SQL injection في معامل URL أو جسم JSON، وعرض عنصر HTML مخزّن في سجل يُحذف بعد الاختبار، وانعكاس وسم HTML **غير تنفيذي**. ظهور الوسم دون ترميز هو مؤشر حقن HTML يحتاج مراجعة، وليس إثبات XSS. يحدد ملف النطاق المضيف والمسار والحساب والمعامل لكل حالة، ويقيّد مدة التفويض والطلبات وحجم الاستجابة. يتطلب HTTPS إلا لخدمة loopback المحلية، ولا يتبع التحويلات أو وكيل البيئة.

يقارن `api-coverage` الحالات المحددة مع ملف OpenAPI محلي مصرح به. يعرض كل مسار وطريقة طلب بحالة `uncovered` أو `planned` أو `tested` أو `partially_tested` أو `needs_review` أو `manual_required`. عند تمرير `--job` يربط أدلة مهمة مكتملة من **نسخة النطاق وسياسة الاختبارات نفسيهما**. تعني `tested` أن فحصًا محددًا نُفذ، ولا تعني أن المسار آمن بالكامل. لا توسّع وثيقة OpenAPI التفويض الحي.

```bash
# انسخ مثال النطاق وضع مرجع إذن حقيقي ومدة سارية.
audit validate ./examples/api-scope.json
audit api-coverage ./examples/api-scope.json --repo fixture-api --file openapi.yaml
audit api-test ./examples/api-scope.json
audit api-coverage ./examples/api-scope.json --repo fixture-api --file openapi.yaml --job JOB_ID
audit export JOB_ID --format md --output ./api-review.md
```

المثال يعمل على loopback فقط. للأهداف الخارجية استخدم حسابات وبيانات تملكها وحدد المضيف والمسارات المصرح بها بدقة. يتطلب إثبات XSS المنعكس أو DOM، وحقن SQL الأعمى، وSSRF، ورفع الملفات، ومنطق الأعمال، ومصفوفة الصلاحيات الأوسع فحوصًا خاصة بكل نقطة نهاية ومراجعة بشرية. [دليل الحالات والتغطية](docs/dynamic-coverage.md).

ينشئ `python3 examples/run_api_demo.py ./new-api-demo` تجربة محلية كاملة قبل الإصلاح وبعده. [التنبيهات قبل الإصلاح](example-results-api-15/before.md) · [النتيجة بعد الإصلاح](example-results-api-15/after.md) · [التغطية](example-results-api-15/coverage-after.json) · [المقارنة](example-results-api-15/comparison.json).

## منهجية مسارات الويب في 1.3

يربط أمر `web-plan` قوائم URL التي يزوّدها المشغّل، مثل مخرجات `waybackurls`، بحالات API المصرّح بها. أضف إلى ملف النطاق سياسة `web` تحتوي أسماء المضيفين الدقيقة، وبدايات المسارات المعتمدة، والحد الأعلى لعدد الأسطر. ثم نفّذ `audit web-plan ./web-scope.json --urls ./examples/archived-urls.txt --source waybackurls > web-plan.json`. يحذف الأمر قيم معاملات الاستعلام، ويرفض المسارات خارج النطاق، ويسجّل مراحل الجمع والفرز والتحقق والتقرير من دون زيارة أي URL. نتيجة `kxss` عن انعكاس معامل هي مؤشر يحتاج مراجعة، وليست إثبات XSS. يتطلب زحف Katana وقوالب Nuclei وsqlmap وZAP حدودًا منفصلة قبل استخدامها على خدمة حية. [تفاصيل المنهجية والأدوات](docs/web-methodology.md) · [مثال الخطة](example-results-web/plan.json)

## ربط نتائج الأدوات في 1.4

يستورد `web-import` نتائج Nuclei بصيغة JSONL وتقرير ZAP Traditional JSON، منفردين أو معًا، بعد التحقق من النطاق. قد تحتوي الملفات الأصلية طلبات ورموز دخول وحمولات؛ احفظها في مكان خاص. يحتفظ ScopeAudit فقط بمعرّف القاعدة والخطورة والثقة والمسار والمعامل إن وُجد وبصمة ملف المصدر. يجمع الملاحظات المتشابهة في ارتباط واحد مع إبقاء دليل كل أداة مستقلًا، ويصدر Markdown وJSON وSARIF. يمكن ربط مهمة API مكتملة عبر `--api-job` إذا تطابق ملف النطاق وسياسة الفحص؛ ويتطلب الربط تطابق البروتوكول والمضيف والمنفذ ونوع المشكلة والمسار والمعامل المعني. يبقى الارتباط `needs_review`.

```bash
audit web-import ./web-scope.json --nuclei ./examples/nuclei-results.jsonl --zap ./examples/zap-results.json
audit export IMPORT_JOB --format md
audit export IMPORT_JOB --format sarif --output ./web-review.sarif
```

تبقى التنبيهات المستوردة `needs_review` حتى تُراجع أدلتها؛ تطابق قاعدة أداة لا يثبت وحده قابلية الاستغلال. الأمر يستورد النتائج ولا يشغّل Nuclei أو ZAP أو sqlmap ضد هدف. [تفاصيل الاستيراد](docs/web-methodology.md) · [تقرير تجريبي](example-results-web/imported.md)

## اختبارات API المصرّح بها في 1.2

ينفّذ أمر `api-test` فحوصًا محدودة على بيئة اختبار محددة صراحةً: وصول حسابين إلى كائن مملوك، ومؤشر SQL injection في معامل URL أو JSON، وعرض عنصر HTML مخزّن مع حذف السجل، وانعكاس وسم HTML غير تنفيذي. انسخ [مثال النطاق](examples/api-scope.json)، وضع مرجع التفويض ومدته الفعليين، وحدد فقط نقاط النهاية والحسابات التجريبية التي تملكها أو لديك إذن باختبارها. المثال يحتوي قيمًا بديلة. أدخل رموز الحسابات عبر متغيرات البيئة المذكورة في ملف النطاق؛ لا تضعها في الملف أو وسائط الأمر. يتطلب الهدف HTTPS، عدا عنوان loopback المحلي. يمنع التطبيق إعادة التوجيه واستخدام الوكيل من البيئة، ولا يشغّل JavaScript أو أوامر قاعدة البيانات؛ بل يقارن استجابات HTTP للبيانات التجريبية المحددة.

```bash
export SCOPEAUDIT_OWNER_TOKEN='test-account-token'
export SCOPEAUDIT_PEER_TOKEN='second-test-account-token'
audit validate ./api-scope.json
audit api-test ./api-scope.json
audit status JOB_ID
audit export JOB_ID --format md --output ./api-review.md
audit export JOB_ID --format json --output ./api-review.json
audit export JOB_ID --format sarif --output ./api-review.sarif
# بعد إصلاح الخدمة التجريبية، أعد الفحص بالنطاق نفسه ثم قارن التشغيلين.
audit api-test ./api-scope.json
audit compare BEFORE_JOB AFTER_JOB
```

يحفظ كل فحص معرّف دليل وحالة HTTP أو ملاحظة منطقية من دون جسم الاستجابة أو رمز الدخول. ينتج الفحص الفاشل تنبيهًا وإصلاحًا مقترحًا. قد تُظهر المقارنة زوال التنبيه بعد نجاح إعادة الفحص، وتبقى النتيجة غير الحاسمة `needs_review`. يعيد التطبيق التحقق من مدة التفويض خلال التنفيذ، ويقيد عدد الطلبات بقيمة `max_requests` بين 1 و200. يمكن استئناف المهمة المتوقفة بأمر `audit resume JOB_ID`؛ يعيد هذا الأمر الحالات من البداية، لذا اجعل البيانات التجريبية قابلة لإعادة الاستخدام وتحقق من حذف أي سجل أنشئ قبل انقطاع المهمة. نتيجة المسبار دليل محدود للحالة المحددة وليست اختبار اختراق شاملًا. لا تتصل الاختبارات المرفقة بأي هدف خارجي.

[تقرير API التجريبي](example-results-api/before.md) · [إعادة الفحص الناجحة](example-results-api/after.md) · [المقارنة](example-results-api/comparison.json)

يعرض `audit tool-plan ./api-scope.json` الأدوات المناسبة لكل الحالات المعتمدة، أو استخدم `audit tool-plan ./api-scope.json --case search_fixture` لحالة واحدة. يربط الأمر مؤشر SQL injection بمراجعة `sqlmap` محدودة ومصرّح بها منفصلًا، والوصول إلى الكائن وXSS بمراجعة يدوية عبر ZAP. لا يشغّل الأداتين ولا يعرض رموز الحسابات. [آلية استخدام كل أداة وترخيصها](docs/tools.md#optional-tools-for-api-cases)

لتجربة اتصال HTTP فعلي على Ubuntu، شغّل `python3 examples/api_fixture.py` في طرفية. انسخ `examples/api-scope.json` إلى ملف عمل خاص واضبط مرجع التفويض ومدة سريانه. في طرفية ثانية عيّن `SCOPEAUDIT_OWNER_TOKEN=owner-demo-token` و`SCOPEAUDIT_PEER_TOKEN=peer-demo-token`، ثم نفّذ `audit validate ./api-scope.json` و`audit api-test ./api-scope.json`. أوقف خادم المثال وأعد تشغيله بأمر `python3 examples/api_fixture.py --fixed`، ثم أعد `api-test` وقارن معرّفي المهمتين. يستمع المثال على `127.0.0.1:8080` فقط ويستخدم رموزًا تجريبية قابلة للتخلص منها. احتفظ بالرموز الحقيقية في البيئة أو مخزن أسرار.

## ١. التثبيت وأول تدقيق

النسخة مهيأة لـ Ubuntu 24.04 LTS بمعمارية x86-64 وPython 3.12 من حزم Ubuntu. يحتوي `requirements.lock` على إصدارات وبصمات SHA-256 لثلاث وثلاثين حزمة، بما فيها pip. نفّذ الأوامر من مجلد المشروع بعد فك الأرشيف.

```bash
sudo apt-get update
sudo apt-get install -y python3.12-venv git
python3.12 -m venv .venv
.venv/bin/python -m pip install --only-binary=:all: --require-hashes -r requirements.lock
.venv/bin/python -m pip check
python3 deploy/install_tools.py
audit() { .venv/bin/python -I ./auditctl --state "$PWD/audit-state" "$@"; }
python3 examples/make_demo.py ./demo
audit validate ./demo/scope.json
audit run ./demo/scope.json
audit status
```

ينشئ المثال مستودع Git محليًا جديدًا ويسجّل فيه ملفات اصطناعية ومجلدًا شقيقًا خارج النطاق، ثم يكتب تفويضًا يسري 24 ساعة على ملفات المثال. يطبع أمر التشغيل معرّف المهمة في السطر الأول. ستجد التقارير في `audit-state/reports/JOB/`. لحالة مهمة نشطة أو إيقافها، افتح طرفية ثانية واستخدم دالة `audit` نفسها ومجلد الحالة نفسه.

```bash
JOB=replace_with_printed_id
audit status "$JOB"
audit export "$JOB" --format md
audit export "$JOB" --format json --output ./review.json
audit export "$JOB" --format sarif --output ./review.sarif
audit stop "$JOB"
audit resume "$JOB"
audit compare "$JOB" SECOND_COMPLETED_JOB
```

## البحث والأدلة والتحقق في 1.1

بعد تثبيت حزم Python شغّل `python3 deploy/install_tools.py`. يتحقق المثبّت من بصمات Semgrep 1.187.0 وOSV-Scanner 2.7.1. تفحص القواعد المرفقة Python وJavaScript وTypeScript. يدعم فحص التبعيات الجديد ملفات npm package-lock بالإصدارين 2 و3. ضع قاعدة npm الرسمية في `/var/lib/scopeaudit-osv/osv-scalibr/npm/all.zip` للتشغيل العادي. يستخدم المثال قاعدة محلية تحتوي نشرة واحدة معلومة. [قاعدة OSV المحلية](https://google.github.io/osv-scanner/usage/offline-mode/)

```bash
.venv/bin/python examples/verify_demo.py ./acceptance --online
.venv/bin/python examples/verify_demo.py ./acceptance-ai --online --ollama qwen2.5-coder:7b
audit research ./demo/scope.json --id GHSA-c2qf-rxjj-qqgw --online
audit research ./demo/scope.json --id ASVS-5.0.0-12.3.2 --online
audit research ./demo/scope.json --package npm semver 7.5.1 --online
audit verify BEFORE_JOB FIXED_JOB --output-dir ./verified
```

للبحث باسم حزمة أضف `"public_packages":["npm/semver"]` إلى النطاق. يجلب `--online` المراجع العامة ويحفظ تاريخها ونطاقاتها وإصدارات الإصلاح الموثقة. عند حذف الخيار يقرأ الأمر النسخة المحلية. نفّذ البحث قبل التدقيق لإرفاق المراجع بنتائجه.

يحدد النطاق المزوّد والنموذج. تقبل `timeout_seconds` مهلة من ثانية إلى 300 ثانية. يتحقق التطبيق من JSON ومن إسناد التقييم والإصلاح إلى أدلة التنبيه. يعرض المعلومات الناقصة ويرسل الحالات الملتبسة إلى المراجعة البشرية. لكل تنبيه قالب تحقق أو خطوة يدوية. لسيناريو صلاحيات GitHub، أضف مثلًا `"ci_permissions":{".github/workflows/test.yml":{"build":{"contents":"read"}}}` داخل تعريف المستودع.

شغّل تدقيقًا قبل الإصلاح وبعده بنفس سياسة النطاق. يطابق أمر التحقق بصمة الملف المحلي مع بصمة التشغيل المصحح، ثم ينفذ فحص TLS أو خريطة أذونات المهمة أو النشرة والتبعية. النتيجة ناجحة أو فاشلة أو تحتاج مراجعة. يسرد التقرير الملفات المفحوصة والمتجاوزة وأسباب التجاوز، ودليل كل أداة، ومسارات SARIF المعتمدة، وبصمة النسخة المصحّحة. [نموذج التقرير](example-results/report.md)

## ٢. ضبط النطاق والتفويض

ابدأ بنسخة من `examples/local-scope.json` أو `examples/github-scope.json`. املأ `authorization.reference` بمرجع موافقة المالك و`from` و`until` بتاريخين يتضمنان الإزاحة الزمنية. القوالب مرفقة بمرجع فارغ لكي يملأه المشغّل. احفظ ملف النطاق في موقع يديره صاحب التفويض ويستطيع حساب الخدمة قراءته. تعتمد المنصة على هذا الملف لإثبات حدود الموافقة ومدتها. التحقق من هوية صاحب الموافقة واعتماد المرجع يتمان ضمن إجراءات الجهة المشغّلة.

لكل مستودع `id` فريد. محليًا يحدد `root` الجذر، ويمكن أن يكون مسارًا نسبيًا إلى ملف النطاق. تحدد `directories` المجلدات المصرّح بقراءتها مع محتوياتها. القيمة `"."` تمنح النطاق للمستودع كله. اختر مجلد حالة مستقلًا عن مسارات المراجعة. تراقب المنصة التفويض أثناء العمل، وتوقف المهمة وتكتب السبب في سجلها عند سحبه أو تعديله أو انتهاء مدته. ابدأ مهمة جديدة بعد تجديد التفويض.

| القيمة في `sources` | التغطية |
|---|---|
| `source` | خمس قواعد Bandit لكود Python، وفحص مؤشرات أسرار في Python وJavaScript وTypeScript وGo وRust وJava وC وC++ وC# وRuby وPHP وKotlin وSwift وshell. |
| `dependencies` | ملفات `requirements*.txt`. تُفحص صيغة التثبيت، ويمكن الاستعلام عن الثغرات المعلنة لكل `name==version`. أدرج التبعيات العابرة في القائمة المحلولة. |
| `docker` | تحديد مستخدم root صراحة في المرحلة النهائية لملف Dockerfile، وتشغيل خدمات Compose بخيار privileged. |
| `ci` | صلاحية write-all على مستوى سير عمل GitHub أو إحدى مهامه، وتعطيل التحقق من شهادة Git عبر متغيرات GitLab CI. |
| `openapi` | إعلان HTTP في قائمة الخوادم الرئيسية أو schemes في ملفات openapi أو swagger بصيغة JSON أو YAML. |
| `reports` | تقارير SARIF 2.1.0 التي يحدد المستخدم مساراتها في `reports`، وتعليقات فحوص GitHub المحددة في `check_runs`. |

يتجاوز الجرد الروابط الرمزية والملفات ذات الروابط الصلبة المتعددة ومجلدات إدارة الإصدارات والتبعيات الشائعة. يُفتح كل ملف من خلال واصف المجلد مع منع تتبّع الروابط. الحد 1 MiB لكل ملف نصي بترميز UTF-8 و5,000 وحدة لكل مهمة. تحتاج أسماء YAML المستعارة والمفاتيح المكررة إلى مراجعة يدوية. تغطي قاعدة Dockerfile تعليمات المستخدم العادية أحادية السطر.

لمراجعة SARIF وحده، فعّل `sources: ["reports"]` وأدرج مسارات التقارير النسبية في `reports`. استخدم `reported_files` للسماح بمواقع مصدر محددة داخل النطاق حتى لو كانت ملفاتها غير موجودة محليًا. يطابق المستورد المسارات النسبية في التقرير مع القائمة المصرّح بها، ويسجل عدد النتائج ذات المواقع المستبعدة. يشير التنبيه الخالي من الموقع إلى ملف التقرير. تحصل القواعد المعروفة على تفسير محلي. يحتفظ المستورد بمعرّفات الثغرات وبعض قواعد الإعدادات ويستخدم بصمة للقواعد الأخرى. يحذف رسائل الأدوات الخام ومقتطفات الأدلة التي قد تحتوي أسرارًا.

تفعيل `"pypi": true` يمنح الإذن لإرسال أسماء الحزم وإصداراتها المثبّتة إلى خدمة نشرات PyPI. يستعلم محوّل pip-audit عن الأزواج المقروءة مباشرة. يبلّغ عن المدخلات غير المدعومة، بما فيها روابط المصادر وتعليمات تضمين ملفات أخرى. يسجّل التقرير حدود فحص التبعيات عند تعطيل الاستعلام.

### الموصل المخصص لـ GitHub

حدد `owner/repo`، وبصمة commit كاملة من 40 خانة، وقائمة `files` بالملفات المسموح بجلبها. للحصول على تعليقات CI أضف معرّفات check runs رقمية تحت `check_runs` وفعّل مصدر `reports`. اضبط `GITHUB_TOKEN` برمز دقيق الصلاحيات للمستودع المعني، بصلاحية **Contents: read** للمصدر و**Checks: read** للتعليقات. يجلب الموصل شجرات Git اللازمة لمعرفة أسماء المدخلات ويتحقق من بصمة محتوى كل ملف مصرح به. يشترط اكتمال فحص CI وتطابق commit، ويصفّي التعليقات حسب المسار. عند رفض الوصول تشير رسالة المهمة إلى مورد المراجعة أو صلاحيات القراءة التي يحتاج المالك إلى التحقق منها. [أشجار Git](https://docs.github.com/en/rest/git/trees) · [فحوص GitHub](https://docs.github.com/en/rest/checks/runs)

## ٣. المزوّدون وحماية البيانات

اضبط كائن `provider` في النطاق. اختر اسم نموذج متاح لحسابك أو مثبّت محليًا في Ollama. مثال محلي:

```json
{"name": "ollama", "model": "qwen2.5:7b", "send_snippets": false}
```

| `name` | الإعداد |
|---|---|
| `none` | القيمة الافتراضية لتشغيل الفحوص الأساسية دون نموذج. |
| `openai` | متغير البيئة `OPENAI_API_KEY`. |
| `anthropic` | متغير البيئة `ANTHROPIC_API_KEY`. |
| `gemini` | متغير البيئة `GEMINI_API_KEY`. |
| `ollama` | خدمة محلية على `127.0.0.1:11434` مع نموذج مثبّت مسبقًا. |

مرّر المفاتيح من البيئة أو احقنها من مخزن أسرار. عند اختيار مزوّد ترسل المنصة القاعدة وسبب التنبيه المنظّم والخطورة والثقة والإصلاح المقترح. قد يتضمن تنبيه التبعيات اسم الحزمة ومعرّف النشرة. يتطلب إرسال مقتطف تفعيل `send_snippets` صراحة. في هذه النسخة يقتصر المقتطف على ثلاثة أسطر Python حول النتيجة المباشرة، وتُحجب الأسماء والقيم الحرفية والتعليقات قبل الإرسال. تنبيهات الأسرار مستثناة من المقتطفات. تُحفظ إجابة النموذج في حقل مستقل. لا يملك النموذج واجهة لتنفيذ أوامر، ويحدد التطبيق عمليات التحليل. تظهر أخطاء خدمة النموذج في ملاحظات التغطية، وللطلب مهلة مستقلة بعد حفظ نتائج الكواشف.

## ٤. قراءة التقارير والمقارنة

تتضمن النتيجة الملف والسطر إن توفر ومصادر الرصد وسبب التنبيه والخطورة والثقة وخطوة إصلاح. توضع صلة ASVS حيث يوجد ضابط مناسب، وفي حقل `model` يظهر تفسير النموذج إن توفر. يسبق ترتيب الخطورة ترتيب الثقة. يحتفظ محوّل Bandit بتقييمات الأداة، وتأخذ التنبيهات الأخرى قيم القاعدة المحلية. تطابق نشرة تبعية عالي الثقة ومتوسط أولوية الفرز حتى تقدير أثرها في التطبيق.

تندمج التنبيهات المتطابقة في المستودع والمسار والقاعدة والتفصيل والسطر مع الاحتفاظ بأسماء الأدوات. تربط المقارنة القاعدة بالملف وموضع بنيوي مثل استدعاء داخل دالة أو مسار مفتاح YAML. تبقى المطابقة الملتبسة للمراجعة البشرية. قارن مهمتين مكتملتين لهما سياسة تغطية متطابقة. تعرض `new` التنبيهات الجديدة، و`resolved` التنبيهات التي اختفى رصدها، و`unchanged` عدد المتبقي، و`needs_review` الحالات التي نقصت أدلتها. راجع التغيير الفعلي قبل إغلاق التنبيه.

## ٥. التشغيل الدوري على VPS

تعمل خدمة systemd بحساب محدود الصلاحيات وتخزن الحالة في `/var/lib/scopeaudit`. يستدعي المؤقت التدقيق يوميًا في **03:00 UTC**، وبعد الإقلاع بدقيقتين لاستعادة العمل. تلحق آلية Persistent بالتشغيل اليومي الفائت. للتثبيت من الأرشيف على خادم جديد:

```bash
sudo apt-get install -y python3.12-venv
sudo useradd --system --user-group --home-dir /var/lib/scopeaudit --shell /usr/sbin/nologin scopeaudit
sudo install -d /opt/scopeaudit /etc/scopeaudit
sudo tar xzf scopeaudit-2.3.2.tar.gz -C /opt/scopeaudit --strip-components=1
sudo python3.12 -m venv /opt/scopeaudit/.venv
sudo /opt/scopeaudit/.venv/bin/python -m pip install --only-binary=:all: --require-hashes -r /opt/scopeaudit/requirements.lock
sudo python3 /opt/scopeaudit/deploy/install_tools.py
sudo install -o root -g scopeaudit -m 0640 /opt/scopeaudit/examples/local-scope.json /etc/scopeaudit/scope.json
sudoedit /etc/scopeaudit/scope.json
sudo install -m 0644 /opt/scopeaudit/deploy/scopeaudit.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now scopeaudit.timer
sudo systemctl start scopeaudit.service
systemctl list-timers scopeaudit.timer
journalctl -u scopeaudit.service -n 30
```

امنح حساب الخدمة قراءة المجلدات المعتمدة وإمكانية اجتيازها، مثل نسخة مراجعة للقراءة فقط في `/srv/review`. لحقن المفاتيح من systemd يمكن إنشاء `/etc/scopeaudit/keys.env` بملكية root وصلاحية 0600 مع سطر `VARIABLE=value` لكل متغير. لإدارة مهام الخدمة استخدم مجلد الحالة نفسه وحسابها:

```bash
sudo -u scopeaudit /opt/scopeaudit/.venv/bin/python -I /opt/scopeaudit/auditctl --state /var/lib/scopeaudit status
```

تخزن SQLite قائمة الملفات وبصماتها ونتائج الوحدات المكتملة. يمنع قفل المهمة تشغيل عاملين لها في آن واحد. يعيد الاستئناف التحقق من التفويض وبصمة النطاق، ثم يعالج الملفات المتبقية بعد مطابقة بصماتها الأولية. يستأنف `cycle` المهمة المنقطعة، ويحترم الإيقاف اليدوي حتى تشغيل `resume`. يبدأ الاستدعاء الدوري التالي للمهمة المكتملة جولة جديدة. افتراضيًا مهلة الوحدة 90 ثانية، وميزانية استدعاء العامل 3,600 ثانية، مع إعادة محاولة واحدة لكل وحدة بعد عطل عابر. يضبط `limits` هذه القيم.

## تشخيص الأخطاء

| ما تراه | الإجراء |
|---|---|
| تفويض مفقود أو منتهي، أو تغيّر ملف النطاق | اعرض `status JOB`، وجدّد الموافقة ثم ابدأ مهمة جديدة. تُسجّل أخطاء `validate` المستقلة تحت `validation` في جدول events. |
| رفض GitHub الوصول | اطلب من مالك المصدر التحقق من المستودع والـ commit ومعرّف الفحص وصلاحيات الرمز. |
| ملف غير متاح أو تغير بعد الجرد | تحقّق من صلاحيات حساب الخدمة والروابط، واستخدم نسخة مصدر مستقرة. |
| غياب تفسير النموذج | راجع ملاحظات التغطية واسم النموذج والمفاتيح والوصول إلى الخدمة. |
| انقطاع العامل | افحص `status JOB` ثم شغّل `resume JOB` أو انتظر المؤقت. للمهمة ذات الفشل النهائي ابدأ تشغيلًا جديدًا. |
| انقضاء المهلة | راجع الملف المحدد وزمن الشبكة أو النموذج. اضبط حدود مهمة جديدة عند الحاجة. |
| مشكلة تحقق حزمة أثناء التثبيت | تحقّق من معمارية الخادم وإصدار Python والاتصال بمستودع الحزم وملف القفل المرفق. |

يرجع التدقيق المكتمل الرمز 0 حتى عند وجود تنبيهات. ترجع أخطاء التفويض والإعداد والفشل النهائي الرمز 2. تستطيع CI اتخاذ قرار الإصدار من خطورة النتائج في JSON. لتشغيل الاختبارات استخدم `.venv/bin/python -m unittest discover -s tests -v`.

## النشر على GitHub

يتضمن المشروع [ترخيص Apache-2.0](LICENSE)، و[دليل المساهمة](CONTRIBUTING.md)، و[سياسة الإبلاغ الأمني](SECURITY.md)، وقالب Pull Request و`.gitignore` و[سير CI](.github/workflows/ci.yml) على Ubuntu 24.04. يثبت CI حزم Python ببصماتها والأدوات بإصداراتها المثبتة، ثم يشغّل الاختبارات وأمثلة API والمساعد التلقائي والويب والخدمات ومحرك التشغيل واكتشاف الروابط على loopback، ويتحقق من النتائج وتجاوز المسارات غير المعتمدة وحجب الرموز. لا يتصل بهدف خارجي.

المصدر منشور في المستودع العام [Ali133-7/scopeaudit](https://github.com/Ali133-7/scopeaudit). مخرجات الأمثلة اصطناعية وليست نتائج فحص هدف حي. للإبلاغ عن مشكلة أمنية في المشروع، اتبع [SECURITY.md](SECURITY.md).

