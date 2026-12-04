Простой тестер стратегий по списку из файла.
Скопируйте эту директорию под другим именем в blockcheck2.d, отредактируйте list файлы, впишите туда свои стратегии.
В диалоге blockcheck2.sh выберите тест с названием вашей директории.
Можно комментировать строки символом '#' в начале строки.
Строки стратегий разбираются как данные, а не выполняются оболочкой: пробелы разделяют аргументы, кавычки группируют пробелы, обратный слэш экранирует следующий символ. Переменные окружения, подстановки команд, glob и shell-операторы не исполняются. Комментарием считается строка, начинающаяся с '#'.
Альтернативный путь до файлов стратегий можно задать переменными LIST_HTTP, LIST_HTTPS_TLS12, LIST_HTTPS_TLS13, LIST_QUIC.

This is a simple strategy tester from files.
Copy this folder, write your strategies into list files and select your test in the blockcheck2 dialog.
Strategy lines are parsed as data and are never evaluated by a shell: whitespace separates arguments, quotes group spaces, and backslash escapes the next character. Environment-variable expansion, command substitution, globbing and shell operators are not executed. Lines starting with '#' are comments.
Strategy list paths can be overridden with LIST_HTTP, LIST_HTTPS_TLS12, LIST_HTTPS_TLS13 or LIST_QUIC.
