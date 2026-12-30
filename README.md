# safe-request-scanner

[English](#english) · [Español](#español) · [한국어](#한국어) · [中文](#中文) · [Русский](#русский)

Security policy / Política de seguridad / 보안 정책 / 安全策略 / Политика безопасности: [SECURITY.md](SECURITY.md)

```sh
npm install safe-request-scanner
```

```ts
import { scanRequest } from 'safe-request-scanner';

const issues = scanRequest({
  url: 'https://example.com/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E',
  body: { username: 'john_doe', filter: "' OR 1=1 --" },
  headers: { 'User-Agent': 'Mozilla/5.0' },
  cookies: { sessionId: 'abcd1234' },
  options: {
    checkUrl: { keys: false, values: true },
    checkBody: { keys: true, values: true, maxLength: 50_000 },
  },
});

if (issues.length > 0) {
  issues.forEach((issue) => console.warn(issue));
}
// XSS detected in URL: "https://example.com/search?q=<script>alert(1)</script>".
// XSS detected in q: "<script>alert(1)</script>".
// SQL Injection detected in filter: "' OR 1=1 --".
```

---

## English

### Description

`safe-request-scanner` scans HTTP request data for signs of common attacks: SQL injection, XSS, command injection, LDAP injection, XPath injection, XXE and file inclusion. It checks the URL and its query string, the body (including nested objects and arrays), headers, `FormData` and cookies.

Each value is checked as it arrives and also after decoding: URL encoding (up to two levels), HTML entities (`&lt;`, `&lt`, `&#60;`) and JavaScript escapes (`\u003c`, `\x3c`).

> This library is a heuristic helper, not a web application firewall. It does not replace parameterized queries, output encoding or input validation.

### Options

`options` has one block per part of the request: `checkUrl`, `checkBody`, `checkHeaders`, `checkFormData` and `checkCookies`. Each block accepts:

| Option | Default | Meaning |
|---|---|---|
| `keys` | `true` | Scan keys / parameter names. |
| `values` | `true` | Scan values. |
| `detectSentences` | `true` | Report full SQL statements (`SELECT … FROM t`, `DELETE FROM t`, …). |
| `detectReservedWords` | `true` | Report SQL injection payloads (`' OR 1=1`, `UNION SELECT`, …). |
| `maxLength` | `100000` | Values longer than this are reported, and still scanned up to an internal limit. |

### Return value

`scanRequest` returns an array of strings, one per finding. Each detector is reported at most once per value. Messages quote a short, escaped excerpt of the value (200 characters at most) and never the whole value, so they are safe to log.

The scan also reports, as findings:
- bodies nested deeper than 8 levels;
- bodies or forms with more than 10,000 values.

### API

| Function | Description |
|---|---|
| `scanRequest(params)` | Scans a whole request. |
| `scanUrl(url, options)` | Scans a URL and its query string. |
| `scanBody(body, options)` | Scans a request body. |
| `scanHeaders(headers, options)` | Scans headers. |
| `scanFormData(formData, options)` | Scans a `FormData` object. |
| `scanCookies(cookies, options)` | Scans cookies. |
| `isSQLSentence(input)` | `true` if the text contains a SQL statement. |
| `detectSQLInjection(input)` | `true` if the text contains a SQL injection payload. |
| `detectXSS(input)` | `true` if the text contains an XSS payload. |
| `detectCommandInjection(input)` | `true` if the text contains a command injection payload. |
| `detectLDAPInjection(input)` | `true` if the text contains an LDAP injection payload. |
| `detectXPathInjection(input)` | `true` if the text contains an XPath injection payload. |
| `detectFileInclusion(input)` | `true` if the text contains a file inclusion or path traversal payload. |
| `detectXXEInjection(input)` | `true` if the text contains an XXE payload. |

### Security

Report vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/anguve/safe-request-scanner/security/advisories/new), or by email as described in [SECURITY.md](SECURITY.md).

- **0.4.6-alpha** fixes a regular expression denial of service (ReDoS, CWE-1333) in the SQL and XXE detectors. Versions from 0.0.10-alpha up to 0.4.5-alpha are affected, except 0.1.2-alpha.
- **0.4.8-alpha** restores `DELETE FROM` detection, reports values past the scan limits and reduces false positives.

Credit: F1Security Team HLML (@HLMLSAMDO).

### Contributing

Contributions are welcome: fork the repository, create a branch, commit your changes and open a pull request. Run `npm test` before you open it.

---

## Español

### Descripción

`safe-request-scanner` analiza los datos de una petición HTTP en busca de señales de ataques comunes: inyección SQL, XSS, inyección de comandos, inyección LDAP, inyección XPath, XXE e inclusión de archivos. Revisa la URL y su query string, el body (incluidos objetos y arrays anidados), los encabezados, el `FormData` y las cookies.

Cada valor se revisa tal como llega y también decodificado: codificación URL (hasta dos niveles), entidades HTML (`&lt;`, `&lt`, `&#60;`) y escapes de JavaScript (`\u003c`, `\x3c`).

> Esta librería es una ayuda heurística, no un firewall de aplicaciones web. No sustituye las consultas parametrizadas, la codificación de salida ni la validación de entradas.

### Opciones

`options` tiene un bloque por cada parte de la petición: `checkUrl`, `checkBody`, `checkHeaders`, `checkFormData` y `checkCookies`. Cada bloque acepta:

| Opción | Por defecto | Significado |
|---|---|---|
| `keys` | `true` | Escanea las claves o nombres de parámetro. |
| `values` | `true` | Escanea los valores. |
| `detectSentences` | `true` | Reporta sentencias SQL completas (`SELECT … FROM t`, `DELETE FROM t`, …). |
| `detectReservedWords` | `true` | Reporta payloads de inyección SQL (`' OR 1=1`, `UNION SELECT`, …). |
| `maxLength` | `100000` | Los valores más largos se reportan y se siguen escaneando hasta un tope interno. |

### Valor de retorno

`scanRequest` devuelve un array de cadenas, una por hallazgo. Cada detector se reporta como máximo una vez por valor. Los mensajes citan un extracto corto y escapado del valor (200 caracteres como máximo), nunca el valor completo, así que se pueden escribir en logs sin riesgo.

El escaneo también reporta como hallazgo:
- bodies anidados a más de 8 niveles;
- bodies o formularios con más de 10.000 valores.

### API

| Función | Descripción |
|---|---|
| `scanRequest(params)` | Escanea una petición completa. |
| `scanUrl(url, options)` | Escanea una URL y su query string. |
| `scanBody(body, options)` | Escanea el body de la petición. |
| `scanHeaders(headers, options)` | Escanea los encabezados. |
| `scanFormData(formData, options)` | Escanea un objeto `FormData`. |
| `scanCookies(cookies, options)` | Escanea las cookies. |
| `isSQLSentence(input)` | `true` si el texto contiene una sentencia SQL. |
| `detectSQLInjection(input)` | `true` si el texto contiene un payload de inyección SQL. |
| `detectXSS(input)` | `true` si el texto contiene un payload XSS. |
| `detectCommandInjection(input)` | `true` si el texto contiene un payload de inyección de comandos. |
| `detectLDAPInjection(input)` | `true` si el texto contiene un payload de inyección LDAP. |
| `detectXPathInjection(input)` | `true` si el texto contiene un payload de inyección XPath. |
| `detectFileInclusion(input)` | `true` si el texto contiene inclusión de archivos o path traversal. |
| `detectXXEInjection(input)` | `true` si el texto contiene un payload XXE. |

### Seguridad

Reporta vulnerabilidades en privado mediante el [reporte privado de vulnerabilidades de GitHub](https://github.com/anguve/safe-request-scanner/security/advisories/new), o por correo como se indica en [SECURITY.md](SECURITY.md).

- **0.4.6-alpha** corrige una denegación de servicio por expresiones regulares (ReDoS, CWE-1333) en los detectores SQL y XXE. Están afectadas las versiones desde 0.0.10-alpha hasta 0.4.5-alpha, excepto 0.1.2-alpha.
- **0.4.8-alpha** recupera la detección de `DELETE FROM`, reporta los valores que superan los límites de escaneo y reduce los falsos positivos.

Crédito: F1Security Team HLML (@HLMLSAMDO).

### Contribuciones

Las contribuciones son bienvenidas: haz un fork del repositorio, crea una rama, haz commit de tus cambios y abre un pull request. Ejecuta `npm test` antes de abrirlo.

---

## 한국어

### 설명

`safe-request-scanner`는 HTTP 요청 데이터에서 일반적인 공격의 흔적을 찾아냅니다. 탐지 대상은 SQL 인젝션, XSS, 명령어 인젝션, LDAP 인젝션, XPath 인젝션, XXE, 파일 인클루전입니다. URL과 쿼리 문자열, 본문(중첩된 객체와 배열 포함), 헤더, `FormData`, 쿠키를 검사합니다.

각 값은 받은 그대로 검사하고, 디코딩한 뒤에도 다시 검사합니다. 디코딩 대상은 URL 인코딩(최대 2단계), HTML 엔티티(`&lt;`, `&lt`, `&#60;`), JavaScript 이스케이프(`\u003c`, `\x3c`)입니다.

> 이 라이브러리는 휴리스틱 보조 도구이며 웹 애플리케이션 방화벽이 아닙니다. 매개변수화된 쿼리, 출력 인코딩, 입력 검증을 대체하지 않습니다.

### 옵션

`options`에는 요청의 각 부분마다 하나의 블록이 있습니다: `checkUrl`, `checkBody`, `checkHeaders`, `checkFormData`, `checkCookies`. 각 블록에서 사용할 수 있는 옵션은 다음과 같습니다.

| 옵션 | 기본값 | 의미 |
|---|---|---|
| `keys` | `true` | 키 또는 매개변수 이름을 검사합니다. |
| `values` | `true` | 값을 검사합니다. |
| `detectSentences` | `true` | 완전한 SQL 문을 보고합니다 (`SELECT … FROM t`, `DELETE FROM t` 등). |
| `detectReservedWords` | `true` | SQL 인젝션 페이로드를 보고합니다 (`' OR 1=1`, `UNION SELECT` 등). |
| `maxLength` | `100000` | 이보다 긴 값은 보고되며, 내부 한도까지는 계속 검사합니다. |

### 반환 값

`scanRequest`는 발견 항목마다 하나씩 문자열 배열을 반환합니다. 각 탐지기는 값 하나당 최대 한 번만 보고됩니다. 메시지에는 값 전체가 아니라 이스케이프된 짧은 발췌(최대 200자)만 들어가므로 로그에 안전하게 기록할 수 있습니다.

다음 경우도 발견 항목으로 보고됩니다.
- 8단계보다 깊게 중첩된 본문
- 값이 10,000개를 넘는 본문 또는 폼

### API

| 함수 | 설명 |
|---|---|
| `scanRequest(params)` | 요청 전체를 검사합니다. |
| `scanUrl(url, options)` | URL과 쿼리 문자열을 검사합니다. |
| `scanBody(body, options)` | 요청 본문을 검사합니다. |
| `scanHeaders(headers, options)` | 헤더를 검사합니다. |
| `scanFormData(formData, options)` | `FormData` 객체를 검사합니다. |
| `scanCookies(cookies, options)` | 쿠키를 검사합니다. |
| `isSQLSentence(input)` | 텍스트에 SQL 문이 있으면 `true`. |
| `detectSQLInjection(input)` | 텍스트에 SQL 인젝션 페이로드가 있으면 `true`. |
| `detectXSS(input)` | 텍스트에 XSS 페이로드가 있으면 `true`. |
| `detectCommandInjection(input)` | 텍스트에 명령어 인젝션 페이로드가 있으면 `true`. |
| `detectLDAPInjection(input)` | 텍스트에 LDAP 인젝션 페이로드가 있으면 `true`. |
| `detectXPathInjection(input)` | 텍스트에 XPath 인젝션 페이로드가 있으면 `true`. |
| `detectFileInclusion(input)` | 텍스트에 파일 인클루전 또는 경로 탐색 페이로드가 있으면 `true`. |
| `detectXXEInjection(input)` | 텍스트에 XXE 페이로드가 있으면 `true`. |

### 보안

취약점은 [GitHub 비공개 취약점 보고](https://github.com/anguve/safe-request-scanner/security/advisories/new)를 통해, 또는 [SECURITY.md](SECURITY.md)에 안내된 이메일로 비공개로 보고해 주세요.

- **0.4.6-alpha**는 SQL 및 XXE 탐지기의 정규 표현식 서비스 거부(ReDoS, CWE-1333) 취약점을 수정했습니다. 0.0.10-alpha부터 0.4.5-alpha까지의 버전이 영향을 받으며, 0.1.2-alpha는 제외됩니다.
- **0.4.8-alpha**는 `DELETE FROM` 탐지를 복구하고, 검사 한도를 넘는 값을 보고하며, 오탐을 줄였습니다.

크레딧: F1Security Team HLML (@HLMLSAMDO).

### 기여

기여를 환영합니다. 저장소를 포크하고, 브랜치를 만들어 변경 사항을 커밋한 뒤 풀 리퀘스트를 열어 주세요. 열기 전에 `npm test`를 실행해 주세요.

---

## 中文

### 简介

`safe-request-scanner` 用于扫描 HTTP 请求数据，查找常见攻击的迹象：SQL 注入、XSS、命令注入、LDAP 注入、XPath 注入、XXE 和文件包含。它会检查 URL 及其查询字符串、请求体（包括嵌套的对象和数组）、请求头、`FormData` 和 Cookie。

每个值既按原样检查，也会在解码后再检查一次。解码包括：URL 编码（最多两层）、HTML 实体（`&lt;`、`&lt`、`&#60;`）以及 JavaScript 转义（`\u003c`、`\x3c`）。

> 本库是启发式辅助工具，不是 Web 应用防火墙。它不能替代参数化查询、输出编码或输入校验。

### 选项

`options` 为请求的每个部分各提供一个配置块：`checkUrl`、`checkBody`、`checkHeaders`、`checkFormData` 和 `checkCookies`。每个配置块支持：

| 选项 | 默认值 | 含义 |
|---|---|---|
| `keys` | `true` | 扫描键名或参数名。 |
| `values` | `true` | 扫描值。 |
| `detectSentences` | `true` | 报告完整的 SQL 语句（`SELECT … FROM t`、`DELETE FROM t` 等）。 |
| `detectReservedWords` | `true` | 报告 SQL 注入载荷（`' OR 1=1`、`UNION SELECT` 等）。 |
| `maxLength` | `100000` | 超过此长度的值会被报告，并在内部上限内继续扫描。 |

### 返回值

`scanRequest` 返回一个字符串数组，每条对应一个发现。同一个值上，每个检测器最多报告一次。消息只引用经过转义的简短片段（最多 200 个字符），不会包含完整的值，因此可以安全地写入日志。

以下情况也会作为发现报告：
- 嵌套超过 8 层的请求体；
- 包含超过 10,000 个值的请求体或表单。

### API

| 函数 | 说明 |
|---|---|
| `scanRequest(params)` | 扫描整个请求。 |
| `scanUrl(url, options)` | 扫描 URL 及其查询字符串。 |
| `scanBody(body, options)` | 扫描请求体。 |
| `scanHeaders(headers, options)` | 扫描请求头。 |
| `scanFormData(formData, options)` | 扫描 `FormData` 对象。 |
| `scanCookies(cookies, options)` | 扫描 Cookie。 |
| `isSQLSentence(input)` | 文本包含 SQL 语句时返回 `true`。 |
| `detectSQLInjection(input)` | 文本包含 SQL 注入载荷时返回 `true`。 |
| `detectXSS(input)` | 文本包含 XSS 载荷时返回 `true`。 |
| `detectCommandInjection(input)` | 文本包含命令注入载荷时返回 `true`。 |
| `detectLDAPInjection(input)` | 文本包含 LDAP 注入载荷时返回 `true`。 |
| `detectXPathInjection(input)` | 文本包含 XPath 注入载荷时返回 `true`。 |
| `detectFileInclusion(input)` | 文本包含文件包含或路径遍历载荷时返回 `true`。 |
| `detectXXEInjection(input)` | 文本包含 XXE 载荷时返回 `true`。 |

### 安全

请通过 [GitHub 私下漏洞报告](https://github.com/anguve/safe-request-scanner/security/advisories/new) 或 [SECURITY.md](SECURITY.md) 中注明的邮箱私下报告漏洞。

- **0.4.6-alpha** 修复了 SQL 与 XXE 检测器中的正则表达式拒绝服务（ReDoS，CWE-1333）。受影响版本为 0.0.10-alpha 至 0.4.5-alpha，0.1.2-alpha 除外。
- **0.4.8-alpha** 恢复了对 `DELETE FROM` 的检测，会报告超出扫描上限的值，并减少了误报。

致谢：F1Security Team HLML (@HLMLSAMDO)。

### 贡献

欢迎贡献：Fork 本仓库，创建分支，提交修改，然后发起 Pull Request。发起之前请先运行 `npm test`。

---

## Русский

### Описание

`safe-request-scanner` проверяет данные HTTP-запроса на признаки распространённых атак: SQL-инъекций, XSS, внедрения команд, LDAP-инъекций, XPath-инъекций, XXE и включения файлов. Библиотека проверяет URL и строку запроса, тело запроса (включая вложенные объекты и массивы), заголовки, `FormData` и cookie.

Каждое значение проверяется в исходном виде и после декодирования: URL-кодирования (до двух уровней), HTML-сущностей (`&lt;`, `&lt`, `&#60;`) и экранирования JavaScript (`\u003c`, `\x3c`).

> Эта библиотека — эвристический помощник, а не межсетевой экран веб-приложений. Она не заменяет параметризованные запросы, кодирование вывода и проверку входных данных.

### Параметры

В `options` есть отдельный блок для каждой части запроса: `checkUrl`, `checkBody`, `checkHeaders`, `checkFormData` и `checkCookies`. Каждый блок принимает:

| Параметр | По умолчанию | Значение |
|---|---|---|
| `keys` | `true` | Проверять ключи и имена параметров. |
| `values` | `true` | Проверять значения. |
| `detectSentences` | `true` | Сообщать о полных SQL-выражениях (`SELECT … FROM t`, `DELETE FROM t` и т. п.). |
| `detectReservedWords` | `true` | Сообщать о полезных нагрузках SQL-инъекций (`' OR 1=1`, `UNION SELECT` и т. п.). |
| `maxLength` | `100000` | О более длинных значениях сообщается, но они всё равно проверяются до внутреннего предела. |

### Возвращаемое значение

`scanRequest` возвращает массив строк, по одной на каждую находку. Каждый детектор сообщает о значении не более одного раза. В сообщениях приводится короткий экранированный фрагмент значения (не более 200 символов), а не всё значение целиком, поэтому их безопасно записывать в журналы.

Находками также считаются:
- тела запросов с вложенностью больше 8 уровней;
- тела запросов или формы, в которых больше 10 000 значений.

### API

| Функция | Описание |
|---|---|
| `scanRequest(params)` | Проверяет весь запрос. |
| `scanUrl(url, options)` | Проверяет URL и строку запроса. |
| `scanBody(body, options)` | Проверяет тело запроса. |
| `scanHeaders(headers, options)` | Проверяет заголовки. |
| `scanFormData(formData, options)` | Проверяет объект `FormData`. |
| `scanCookies(cookies, options)` | Проверяет cookie. |
| `isSQLSentence(input)` | `true`, если текст содержит SQL-выражение. |
| `detectSQLInjection(input)` | `true`, если текст содержит SQL-инъекцию. |
| `detectXSS(input)` | `true`, если текст содержит XSS. |
| `detectCommandInjection(input)` | `true`, если текст содержит внедрение команд. |
| `detectLDAPInjection(input)` | `true`, если текст содержит LDAP-инъекцию. |
| `detectXPathInjection(input)` | `true`, если текст содержит XPath-инъекцию. |
| `detectFileInclusion(input)` | `true`, если текст содержит включение файлов или обход каталогов. |
| `detectXXEInjection(input)` | `true`, если текст содержит XXE. |

### Безопасность

Сообщайте об уязвимостях конфиденциально через [конфиденциальные отчёты об уязвимостях GitHub](https://github.com/anguve/safe-request-scanner/security/advisories/new) или по электронной почте, указанной в [SECURITY.md](SECURITY.md).

- **0.4.6-alpha** исправляет отказ в обслуживании из-за регулярных выражений (ReDoS, CWE-1333) в детекторах SQL и XXE. Уязвимы версии с 0.0.10-alpha по 0.4.5-alpha, кроме 0.1.2-alpha.
- **0.4.8-alpha** возвращает обнаружение `DELETE FROM`, сообщает о значениях, превышающих пределы проверки, и снижает число ложных срабатываний.

Благодарность: F1Security Team HLML (@HLMLSAMDO).

### Участие в разработке

Мы рады вашему участию: сделайте форк репозитория, создайте ветку, закоммитьте изменения и откройте pull request. Перед этим запустите `npm test`.

---

MIT License · Andres Gutierrez · [github.com/anguve/safe-request-scanner](https://github.com/anguve/safe-request-scanner)
