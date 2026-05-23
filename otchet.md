# Отчёт по аудиту безопасности веб-приложения

**Приложение:** Анкета разработчика с авторизацией и админ-панелью  
**Файлы:** index.php, admin.php, styles.css, .htaccess  
**База данных:** u82301

---

## 1. XSS (Cross-Site Scripting)

**Описание уязвимости:** злоумышленник может внедрить JavaScript-код через поля формы (ФИО, биография и т.д.). При выводе этих данных на странице код выполнится в браузере другого пользователя или администратора.

**Методы защиты:**

Все пользовательские данные перед выводом в HTML обрабатываются функцией `escape()`, которая вызывает `htmlspecialchars()` с флагами `ENT_QUOTES | ENT_SUBSTITUTE`. Это превращает опасные символы `<`, `>`, `"`, `'`, `&` в безопасные HTML-сущности.

Пример из index.php — функция экранирования:
```php
function escape(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}
```

Пример из index.php — вывод данных пользователя:
```php
<input type="text" name="full_name"
       value="<?php echo escape($values['full_name']); ?>">
```

Пример из admin.php — вывод в карточке анкеты:
```php
<div class="user-card__label">ФИО</div>
<?php echo escape($sub['full_name']); ?>
```

Было: данные могли бы выводиться напрямую `<?= $sub['full_name'] ?>`, что позволяло выполнять вредоносный JavaScript.

Стало: каждый вывод пользовательских данных обёрнут в `escape()`. Тег `<script>` превращается в `&lt;script&gt;` и отображается как обычный текст.

Дополнительно: на входе данные проходят `trim()` для удаления пробелов, а биография валидируется регулярным выражением, допускающим только буквы, цифры, пробелы и знаки препинания.

```php
'full_name' => trim((string) ($input['full_name'] ?? '')),
```

---

## 2. Information Disclosure (Раскрытие информации)

**Описание уязвимости:** при ошибках PHP или базы данных пользователю могут показываться технические детали — пути к файлам, структура БД, имена таблиц, стек вызовов. Это помогает злоумышленнику спланировать атаку.

**Методы защиты:**

Все обращения к базе данных обёрнуты в блоки `try-catch`. При ошибке пользователю показывается нейтральное сообщение без технических деталей.

Пример из index.php — скрытие деталей ошибки при входе:
```php
} catch (Throwable $exception) {
    setSessionFlash(FLASH_DB_ERROR_SESSION_KEY, 'Не удалось выполнить вход. Попробуйте позже.');
    redirectToForm();
}
```

Пример из index.php — скрытие деталей ошибки при сохранении:
```php
} catch (Throwable $exception) {
    if (isset($pdo) && $pdo instanceof PDO && $pdo->inTransaction()) {
        $pdo->rollBack();
    }
    setCookieArray(FLASH_VALUES_COOKIE, $values, 0);
    setSessionFlash(FLASH_DB_ERROR_SESSION_KEY, 'Не удалось сохранить данные. Попробуйте позже.');
    redirectToForm();
}
```

Было: `'Не удалось сохранить данные: ' . $exception->getMessage()` — выводилось полное сообщение об ошибке PDO, включая имена таблиц и SQL-запрос.

Стало: `'Не удалось сохранить данные. Попробуйте позже.'` — нейтральное сообщение, технические детали скрыты от пользователя.

Дополнительно: пароли пользователей нигде не выводятся в открытом виде. В базе хранятся только bcrypt-хеши. Сгенерированный пароль показывается один раз через flash-сообщение в сессии (на сервере), а не через cookies (в браузере).

```php
'password_hash' => password_hash($generatedPassword, PASSWORD_DEFAULT),
```

---

## 3. SQL Injection

**Описание уязвимости:** злоумышленник может через поля формы вставить SQL-код, который изменит логику запроса к базе данных — например, удалит все данные или получит доступ к чужим записям.

**Методы защиты:**

Все SQL-запросы выполняются через подготовленные выражения (Prepared Statements) с именованными параметрами. Данные передаются отдельно от SQL-кода через метод `execute()`, что делает невозможным изменение логики запроса.

Пример из index.php — вход пользователя:
```php
$statement = $pdo->prepare(
    'SELECT submission_id, password_hash
     FROM submission_accounts
     WHERE login = :login'
);
$statement->execute([':login' => $login]);
```

Пример из index.php — вставка новой анкеты:
```php
$insertStatement = $pdo->prepare(
    'INSERT INTO submissions (full_name, phone, email, birth_date, gender, biography, contract_accepted)
     VALUES (:full_name, :phone, :email, :birth_date, :gender, :biography, :contract_accepted)'
);
$insertStatement->execute([
    ':full_name' => $values['full_name'],
    ':phone' => $values['phone'],
    // ...
]);
```

Пример из admin.php — удаление анкеты:
```php
$pdo->prepare('DELETE FROM submissions WHERE id = :id')->execute([':id' => $deleteId]);
```

Пример из admin.php — обновление анкеты:
```php
$pdo->prepare(
    'UPDATE submissions
     SET full_name = :full_name, phone = :phone, email = :email,
         birth_date = :birth_date, gender = :gender, biography = :biography
     WHERE id = :id'
)->execute([...]);
```

Во всём приложении нет ни одного SQL-запроса с прямой подстановкой переменных в строку. Все параметры передаются через `prepare()` + `execute()`.

Дополнительно: входные данные валидируются регулярными выражениями по белому списку допустимых символов и значений:

```php
$languagePattern = '/^(Pascal|C|C\+\+|JavaScript|PHP|Python|Java|Haskell|Clojure|Prolog|Scala|Go)$/';
if (preg_match($languagePattern, $language) !== 1 || !in_array($language, $availableLanguages, true)) {
    $errors['languages'] = 'Можно выбирать только языки из предложенного списка.';
}
```

---

## 4. CSRF (Cross-Site Request Forgery)

**Описание уязвимости:** злоумышленник может создать вредоносную страницу с формой, которая автоматически отправит POST-запрос на наш сайт от имени авторизованного пользователя. Например, удалить анкету или изменить данные.

**Методы защиты:**

Реализована защита с помощью CSRF-токена. При старте сессии генерируется уникальный 64-символьный токен. Он добавляется скрытым полем в каждую форму. При обработке POST-запроса токен проверяется — если отсутствует или не совпадает, запрос отклоняется.

Пример из index.php — генерация токена:
```php
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}
```

Пример из index.php — скрытое поле в форме:
```html
<form action="" method="post" novalidate>
    <input type="hidden" name="action" value="save">
    <input type="hidden" name="csrf_token"
           value="<?php echo escape($_SESSION['csrf_token'] ?? ''); ?>">
```

Пример из index.php — проверка токена (функция):
```php
function verifyCsrfToken(): void
{
    if (
        !isset($_POST['csrf_token'], $_SESSION['csrf_token'])
        || !hash_equals($_SESSION['csrf_token'], (string) $_POST['csrf_token'])
    ) {
        http_response_code(403);
        die('Ошибка безопасности: недействительный CSRF-токен.');
    }
}
```

Пример из index.php — вызов проверки при каждом POST-действии:
```php
if ($_SERVER['REQUEST_METHOD'] === 'POST' && $action === 'save') {
    verifyCsrfToken();
    // ... обработка формы
}
```

Аналогичная защита реализована в admin.php для форм редактирования и удаления:
```php
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (
        !isset($_POST['csrf_token'], $_SESSION['csrf_token'])
        || !hash_equals($_SESSION['csrf_token'], (string) $_POST['csrf_token'])
    ) {
        http_response_code(403);
        die('Ошибка безопасности: недействительный CSRF-токен.');
    }
    // ... обработка
}
```

Было: формы отправлялись без токена — любой сторонний сайт мог отправить поддельный POST-запрос.

Стало: каждая форма содержит уникальный токен, привязанный к сессии пользователя. Запрос с чужого сайта не будет содержать правильный токен и будет отклонён. Функция `hash_equals()` используется вместо `===` для защиты от timing-атак.

---

## 5. Include (Подключение файлов)

**Описание уязвимости:** если в `include()` используется переменная из пользовательского ввода, злоумышленник может подключить произвольный файл с сервера (Local File Inclusion) или удалённый файл (Remote File Inclusion).

**Методы защиты:**

В приложении `include()` не используется вообще. Весь PHP-код и HTML-шаблон находятся в одном файле (`index.php` или `admin.php`). Нет ни одного подключения файлов с использованием пользовательских данных.

Единственное внешнее подключение — CSS-файл через HTML-тег `<link>`, который не представляет угрозы:
```html
<link rel="stylesheet" href="styles.css">
```

Путь к файлу жёстко прописан и не зависит от пользовательского ввода.

Дополнительно: входные данные проверяются по белому списку допустимых значений. Например, языки программирования проверяются по массиву `$availableLanguages`, пол — по массиву `$genderOptions`:

```php
if (!array_key_exists($values['gender'], $genderOptions)) {
    $errors['gender'] = 'Выберите допустимый пол.';
}
```

---

## 6. Upload (Загрузка файлов)

**Описание уязвимости:** если приложение позволяет загружать файлы, злоумышленник может загрузить PHP-скрипт и выполнить его на сервере, получив полный контроль.

**Методы защиты:**

В приложении не реализована загрузка файлов. Ни одна форма не содержит `<input type="file">`, атрибут `enctype="multipart/form-data"` не используется, массив `$_FILES` не обрабатывается. Уязвимость Upload отсутствует конструктивно.

Все данные передаются исключительно через текстовые поля формы (`<input type="text">`, `<textarea>`, `<select>`) и обрабатываются как строки с валидацией.

---

## Дополнительные меры безопасности

**Сессия:**
```php
session_start([
    'cookie_httponly' => true,
    'cookie_samesite' => 'Lax',
]);
```
- `cookie_httponly` — JavaScript не может прочитать cookie сессии (защита от XSS-кражи сессии)
- `cookie_samesite: Lax` — cookie не отправляется при переходах с чужих сайтов (дополнительная защита от CSRF)

**Хеширование паролей:**
```php
password_hash($generatedPassword, PASSWORD_DEFAULT)
```
Используется bcrypt (PASSWORD_DEFAULT). В базе хранится только хеш, исходный пароль невосстановим.

**HTTP Basic Auth для админки:**
```php
header('WWW-Authenticate: Basic realm="Admin Panel"');
header('HTTP/1.0 401 Unauthorized');
die('Авторизуйтесь для доступа к панели администратора.');
```
Админ-панель защищена отдельным механизмом авторизации через HTTP-заголовки.

**Строгая типизация:**
```php
declare(strict_types=1);
```
Включена строгая проверка типов PHP, что предотвращает неявное приведение типов и связанные с этим ошибки.
