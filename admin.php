<?php

declare(strict_types=1);

session_start([
    'cookie_httponly' => true,
    'cookie_samesite' => 'Lax',
]);

set_time_limit(10);
ini_set('default_socket_timeout', '5');

// Генерация CSRF-токена
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

const DB_HOST = 'localhost';
const DB_PORT = '3306';
const DB_NAME = 'u82301';
const DB_USER = 'u82301';
const DB_PASSWORD = '9281538';

function escape(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function getPdo(): PDO
{
    static $pdo = null;

    if ($pdo !== null) {
        return $pdo;
    }

    $pdo = new PDO(
        sprintf('mysql:host=%s;port=%s;dbname=%s;charset=utf8mb4', DB_HOST, DB_PORT, DB_NAME),
        DB_USER,
        DB_PASSWORD,
        [
            PDO::ATTR_TIMEOUT => 5,
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        ]
    );

    // Таблица для аккаунтов пользователей (из лаб. 5)
    $pdo->exec(
        'CREATE TABLE IF NOT EXISTS submission_accounts (
            id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
            submission_id INT UNSIGNED NOT NULL UNIQUE,
            login VARCHAR(64) NOT NULL UNIQUE,
            password_hash VARCHAR(255) NOT NULL,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            CONSTRAINT fk_submission_accounts_submission
                FOREIGN KEY (submission_id) REFERENCES submissions(id)
                ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci'
    );

    // Таблица для HTTP-авторизации админа
    $pdo->exec(
        'CREATE TABLE IF NOT EXISTS admin_auth (
            id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
            login VARCHAR(64) NOT NULL UNIQUE,
            password_hash VARCHAR(255) NOT NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci'
    );

    // Создаём admin / admin если таблица пуста
    $count = (int) $pdo->query('SELECT COUNT(*) FROM admin_auth')->fetchColumn();
    if ($count === 0) {
        $pdo->prepare('INSERT INTO admin_auth (login, password_hash) VALUES (:login, :hash)')
            ->execute([
                ':login' => 'admin',
                ':hash' => password_hash('admin', PASSWORD_DEFAULT),
            ]);
    }

    return $pdo;
}

// ─── HTTP Basic авторизация ───

$pdo = getPdo();
$isAdmin = false;

if (isset($_SERVER['PHP_AUTH_USER'], $_SERVER['PHP_AUTH_PW'])) {
    $stmt = $pdo->prepare('SELECT password_hash FROM admin_auth WHERE login = :login');
    $stmt->execute([':login' => $_SERVER['PHP_AUTH_USER']]);
    $hash = $stmt->fetchColumn();

    if ($hash !== false && password_verify($_SERVER['PHP_AUTH_PW'], (string) $hash)) {
        $isAdmin = true;
    }
}

if (!$isAdmin) {
    header('WWW-Authenticate: Basic realm="Admin Panel"');
    header('HTTP/1.0 401 Unauthorized');
    die('Авторизуйтесь для доступа к панели администратора.');
}

// ─── Список доступных языков ───

$availableLanguages = [
    'Pascal', 'C', 'C++', 'JavaScript', 'PHP', 'Python',
    'Java', 'Haskell', 'Clojure', 'Prolog', 'Scala', 'Go',
];

$genderOptions = [
    'male' => 'Мужской',
    'female' => 'Женский',
];

$successMessage = null;

// ─── Обработка POST-действий ───

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    // Проверка CSRF-токена
    if (
        !isset($_POST['csrf_token'], $_SESSION['csrf_token'])
        || !hash_equals($_SESSION['csrf_token'], (string) $_POST['csrf_token'])
    ) {
        http_response_code(403);
        die('Ошибка безопасности: недействительный CSRF-токен.');
    }

    // Удаление анкеты
    if (isset($_POST['delete_id'])) {
        $deleteId = (int) $_POST['delete_id'];
        $pdo->prepare('DELETE FROM submissions WHERE id = :id')->execute([':id' => $deleteId]);
        header('Location: admin.php?deleted=1');
        exit;
    }

    // Сохранение изменений
    if (isset($_POST['save_id'])) {
        $saveId = (int) $_POST['save_id'];
        $fullName = trim((string) ($_POST['full_name'] ?? ''));
        $phone = trim((string) ($_POST['phone'] ?? ''));
        $email = trim((string) ($_POST['email'] ?? ''));
        $birthDate = trim((string) ($_POST['birth_date'] ?? ''));
        $gender = trim((string) ($_POST['gender'] ?? 'male'));
        $biography = trim((string) ($_POST['biography'] ?? ''));
        $languages = (array) ($_POST['languages'] ?? []);

        $pdo->prepare(
            'UPDATE submissions
             SET full_name = :full_name, phone = :phone, email = :email,
                 birth_date = :birth_date, gender = :gender, biography = :biography
             WHERE id = :id'
        )->execute([
            ':full_name' => $fullName,
            ':phone' => $phone,
            ':email' => $email,
            ':birth_date' => $birthDate,
            ':gender' => $gender,
            ':biography' => $biography,
            ':id' => $saveId,
        ]);

        // Пересинхронизируем языки
        $pdo->prepare('DELETE FROM submission_languages WHERE submission_id = :sid')->execute([':sid' => $saveId]);

        $langSelect = $pdo->prepare('SELECT id FROM programming_languages WHERE name = :name');
        $langInsert = $pdo->prepare('INSERT INTO submission_languages (submission_id, language_id) VALUES (:sid, :lid)');

        foreach ($languages as $langName) {
            $langSelect->execute([':name' => $langName]);
            $langId = $langSelect->fetchColumn();
            if ($langId !== false) {
                $langInsert->execute([':sid' => $saveId, ':lid' => (int) $langId]);
            }
        }

        header('Location: admin.php?saved=1');
        exit;
    }
}

// ─── Сообщения ───

if (isset($_GET['saved'])) {
    $successMessage = 'Изменения успешно сохранены.';
}
if (isset($_GET['deleted'])) {
    $successMessage = 'Анкета успешно удалена.';
}

// ─── Загрузка данных ───

// Все анкеты с логинами
$submissions = $pdo->query(
    'SELECT s.*, sa.login
     FROM submissions s
     LEFT JOIN submission_accounts sa ON sa.submission_id = s.id
     ORDER BY s.id DESC'
)->fetchAll();

// Языки для каждой анкеты
$languagesBySubmission = [];
if ($submissions !== []) {
    $allLangs = $pdo->query(
        'SELECT sl.submission_id, pl.name
         FROM submission_languages sl
         INNER JOIN programming_languages pl ON pl.id = sl.language_id
         ORDER BY pl.name'
    )->fetchAll();

    foreach ($allLangs as $row) {
        $languagesBySubmission[(int) $row['submission_id']][] = $row['name'];
    }
}

// Статистика по языкам
$stats = $pdo->query(
    'SELECT pl.name, COUNT(sl.submission_id) AS cnt
     FROM programming_languages pl
     LEFT JOIN submission_languages sl ON sl.language_id = pl.id
     GROUP BY pl.id, pl.name
     ORDER BY cnt DESC, pl.name ASC'
)->fetchAll();

?>
<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Админ-панель</title>
    <link rel="stylesheet" href="styles.css">
    <style>
        /* ── Дополнительные стили для админки ── */
        .user-card {
            background: var(--card);
            border: 1px solid var(--border);
            border-radius: 16px;
            padding: 24px;
            margin-bottom: 20px;
        }

        .user-card__header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 16px;
            padding-bottom: 14px;
            border-bottom: 1px solid var(--border);
            flex-wrap: wrap;
            gap: 12px;
        }

        .user-card__id {
            font-size: 12px;
            font-weight: 700;
            color: var(--accent);
            background: rgba(249, 115, 22, 0.1);
            padding: 4px 10px;
            border-radius: 6px;
        }

        .user-card__login {
            font-size: 13px;
            color: var(--muted);
        }

        .user-card__login code {
            color: var(--text);
            font-weight: 600;
        }

        .user-card__info {
            display: grid;
            grid-template-columns: repeat(2, 1fr);
            gap: 10px;
            font-size: 14px;
            color: var(--text);
            line-height: 1.6;
        }

        .user-card__info-full {
            grid-column: 1 / -1;
        }

        .user-card__label {
            font-weight: 600;
            color: var(--muted);
            font-size: 12px;
            text-transform: uppercase;
            letter-spacing: 0.05em;
        }

        .user-card__actions {
            display: flex;
            gap: 10px;
            align-items: center;
        }

        .btn-small {
            padding: 8px 16px;
            border: none;
            border-radius: 8px;
            font: inherit;
            font-size: 13px;
            font-weight: 600;
            cursor: pointer;
            transition: background 0.2s, transform 0.15s;
        }

        .btn-small:hover {
            transform: translateY(-1px);
        }

        .btn-edit {
            background: var(--accent);
            color: #fff;
        }

        .btn-edit:hover {
            background: var(--accent-dark);
        }

        .btn-delete {
            background: var(--danger);
            color: #fff;
        }

        .btn-delete:hover {
            background: #dc2626;
        }

        .edit-form {
            display: none;
            margin-top: 18px;
            padding: 24px;
            background: var(--input-bg);
            border: 1px solid var(--border);
            border-radius: 12px;
        }

        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fill, minmax(140px, 1fr));
            gap: 12px;
        }

        .stat-card {
            background: var(--input-bg);
            border: 1px solid var(--border);
            border-radius: 10px;
            padding: 14px;
            text-align: center;
        }

        .stat-card__name {
            font-size: 14px;
            font-weight: 600;
            color: var(--text);
            margin-bottom: 4px;
        }

        .stat-card__count {
            font-size: 22px;
            font-weight: 800;
            color: var(--accent);
        }

        .nav-links {
            display: flex;
            gap: 10px;
            margin-bottom: 24px;
        }

        .nav-link {
            padding: 10px 20px;
            border: 2px solid var(--accent);
            color: var(--accent);
            border-radius: 8px;
            text-decoration: none;
            font-weight: 700;
            font-size: 14px;
            transition: background 0.2s, color 0.2s;
        }

        .nav-link:hover {
            background: var(--accent);
            color: #fff;
        }

        .nav-link--active {
            background: var(--accent);
            color: #fff;
        }

        @media (max-width: 900px) {
            .user-card__info {
                grid-template-columns: 1fr;
            }
            .user-card__header {
                flex-direction: column;
                align-items: flex-start;
            }
        }
    </style>
    <script>
        function toggleEdit(id) {
            var form = document.getElementById('edit-' + id);
            form.style.display = (form.style.display === 'block') ? 'none' : 'block';
        }
    </script>
</head>
<body>
<div class="layout">

    <!-- ── Sidebar ── -->
    <aside class="sidebar">
        <div class="sidebar__logo">🛠</div>
        <span class="sidebar__tag">Администратор</span>
        <h2 class="sidebar__title">Панель управления</h2>
        <p class="sidebar__desc">Просмотр, редактирование и удаление анкет пользователей. Статистика по языкам программирования.</p>

        <div class="sidebar__steps">
            <div class="step">
                <div class="step__num"><?php echo count($submissions); ?></div>
                <div class="step__text">
                    <strong>Всего анкет</strong>
                    Зарегистрировано пользователей
                </div>
            </div>
            <div class="step">
                <div class="step__num"><?php echo count($stats); ?></div>
                <div class="step__text">
                    <strong>Языков в базе</strong>
                    Доступно для выбора
                </div>
            </div>
        </div>

        <p class="sidebar__footer">
            Админ: <?php echo escape($_SERVER['PHP_AUTH_USER']); ?><br>
            © 2025 DevRegister
        </p>
    </aside>

    <!-- ── Main ── -->
    <main class="main">
        <div class="nav-links">
            <a href="index.php" class="nav-link">Анкета</a>
            <a href="admin.php" class="nav-link nav-link--active">Админ-панель</a>
        </div>

        <div class="main__header">
            <h1>Управление анкетами</h1>
            <p>Все данные, введённые пользователями</p>
        </div>

        <?php if ($successMessage !== null): ?>
            <div class="alert alert--success"><?php echo escape($successMessage); ?></div>
        <?php endif; ?>

        <!-- ── Статистика ── -->
        <div class="section">
            <div class="section__title">Статистика по языкам программирования</div>
            <div class="stats-grid">
                <?php foreach ($stats as $stat): ?>
                    <div class="stat-card">
                        <div class="stat-card__name"><?php echo escape($stat['name']); ?></div>
                        <div class="stat-card__count"><?php echo (int) $stat['cnt']; ?></div>
                    </div>
                <?php endforeach; ?>
            </div>
        </div>

        <!-- ── Анкеты ── -->
        <?php if ($submissions === []): ?>
            <div class="section">
                <p style="color:var(--muted);text-align:center;padding:20px 0;">Анкет пока нет.</p>
            </div>
        <?php endif; ?>

        <?php foreach ($submissions as $sub):
            $subId = (int) $sub['id'];
            $subLangs = $languagesBySubmission[$subId] ?? [];
        ?>
            <div class="user-card">
                <div class="user-card__header">
                    <div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap;">
                        <span class="user-card__id">#<?php echo $subId; ?></span>
                        <span class="user-card__login">
                            Логин: <code><?php echo escape($sub['login'] ?? '—'); ?></code>
                        </span>
                        <span class="user-card__login">
                            <?php echo escape($sub['created_at'] ?? ''); ?>
                        </span>
                    </div>
                    <div class="user-card__actions">
                        <button class="btn-small btn-edit" onclick="toggleEdit(<?php echo $subId; ?>)">Редактировать</button>
                        <form action="admin.php" method="post" style="display:inline;" onsubmit="return confirm('Удалить анкету #<?php echo $subId; ?>?');">
                            <input type="hidden" name="csrf_token" value="<?php echo escape($_SESSION['csrf_token'] ?? ''); ?>">
                            <input type="hidden" name="delete_id" value="<?php echo $subId; ?>">
                            <button type="submit" class="btn-small btn-delete">Удалить</button>
                        </form>
                    </div>
                </div>

                <div class="user-card__info">
                    <div>
                        <div class="user-card__label">ФИО</div>
                        <?php echo escape($sub['full_name']); ?>
                    </div>
                    <div>
                        <div class="user-card__label">Телефон</div>
                        <?php echo escape($sub['phone']); ?>
                    </div>
                    <div>
                        <div class="user-card__label">E-mail</div>
                        <?php echo escape($sub['email']); ?>
                    </div>
                    <div>
                        <div class="user-card__label">Дата рождения</div>
                        <?php echo escape($sub['birth_date']); ?>
                    </div>
                    <div>
                        <div class="user-card__label">Пол</div>
                        <?php echo escape($genderOptions[$sub['gender']] ?? $sub['gender']); ?>
                    </div>
                    <div>
                        <div class="user-card__label">Языки</div>
                        <?php echo $subLangs !== [] ? escape(implode(', ', $subLangs)) : '<span style="color:var(--muted)">Не выбрано</span>'; ?>
                    </div>
                    <div class="user-card__info-full">
                        <div class="user-card__label">Биография</div>
                        <?php echo nl2br(escape($sub['biography'])); ?>
                    </div>
                </div>

                <!-- Форма редактирования -->
                <div class="edit-form" id="edit-<?php echo $subId; ?>">
                    <form action="admin.php" method="post">
                        <input type="hidden" name="csrf_token" value="<?php echo escape($_SESSION['csrf_token'] ?? ''); ?>">
                        <input type="hidden" name="save_id" value="<?php echo $subId; ?>">

                        <div class="form-row form-row--single" style="margin-bottom:14px;">
                            <div class="field">
                                <label>ФИО</label>
                                <input type="text" name="full_name" value="<?php echo escape($sub['full_name']); ?>" required>
                            </div>
                        </div>

                        <div class="form-row" style="margin-bottom:14px;">
                            <div class="field">
                                <label>Телефон</label>
                                <input type="tel" name="phone" value="<?php echo escape($sub['phone']); ?>">
                            </div>
                            <div class="field">
                                <label>E-mail</label>
                                <input type="email" name="email" value="<?php echo escape($sub['email']); ?>">
                            </div>
                        </div>

                        <div class="form-row" style="margin-bottom:14px;">
                            <div class="field">
                                <label>Дата рождения</label>
                                <input type="date" name="birth_date" value="<?php echo escape($sub['birth_date']); ?>">
                            </div>
                            <div class="field">
                                <label>Пол</label>
                                <select name="gender">
                                    <?php foreach ($genderOptions as $gv => $gl): ?>
                                        <option value="<?php echo escape($gv); ?>" <?php echo $sub['gender'] === $gv ? 'selected' : ''; ?>>
                                            <?php echo escape($gl); ?>
                                        </option>
                                    <?php endforeach; ?>
                                </select>
                            </div>
                        </div>

                        <div class="form-row form-row--single" style="margin-bottom:14px;">
                            <div class="field">
                                <label>Языки программирования</label>
                                <select name="languages[]" multiple style="min-height:160px;">
                                    <?php foreach ($availableLanguages as $lang): ?>
                                        <option value="<?php echo escape($lang); ?>" <?php echo in_array($lang, $subLangs, true) ? 'selected' : ''; ?>>
                                            <?php echo escape($lang); ?>
                                        </option>
                                    <?php endforeach; ?>
                                </select>
                            </div>
                        </div>

                        <div class="form-row form-row--single" style="margin-bottom:14px;">
                            <div class="field">
                                <label>Биография</label>
                                <textarea name="biography" rows="4"><?php echo escape($sub['biography']); ?></textarea>
                            </div>
                        </div>

                        <div class="submit-row">
                            <button type="submit" class="btn-submit">Сохранить изменения →</button>
                        </div>
                    </form>
                </div>
            </div>
        <?php endforeach; ?>

    </main>
</div>
</body>
</html>
