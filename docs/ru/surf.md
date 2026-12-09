# Surf

Surf - веб-браузер ospab.os. Версия 0.3.0. Свой движок (`apps/surf-engine`, `no_std`) и два
интерфейса: приложение рабочего стола (`surf::Surf`, GUI) и консольная программа (`surf`, TUI).
JavaScript нет.

Интерфейс повторяет браузер владельца на PyQt (`osas/surf`).

## Соответствие Python и Rust

| Python Surf | Rust |
|---|---|
| QtWebEngine (Chromium) | `surf-engine`: `url`, `html`, `css`, `layout`, `charset`, `inflate`, `png`. Перенести нельзя: JavaScript, WebGL, видео, плагины, просмотр PDF, запросы камеры, микрофона и геолокации, окно сертификата |
| `main.py`: окно, панель, меню, горячие клавиши | `apps/surf/src/gui.rs`: полоса вкладок, панель (назад, вперёд, обновить, домой, адрес, закладка, меню), поиск по странице, строка состояния, всплывающее меню |
| `widgets/tab_bar.py`, вкладки, приватное окно | Вкладки и приватные вкладки в `gui.rs`. Усыпление и вынос вкладки в окно не перенесены |
| `database.py` (SQLite) | Модель данных `engine/profile.rs`, текстовые файлы в `~/.config/surf/`: `settings.conf`, `history.tsv`, `bookmarks.tsv`, `session.tsv` |
| `i18n.py` (ru, en) | `engine/i18n.rs`, ключи те же, где применимо |
| `utils/adblock.py` | `profile::BLOCKED_DOMAINS`, `find_blocked_domain` (тот же список, поддомены тоже) |
| `utils/internal_pages.py` (`surf://...`) | `Profile::page`: HTML строит движок, показывает обычная вёрстка |
| `widgets/reader_view.py` | `browser::reader_doc` (Ctrl+Alt+R) |
| исходный код, масштаб для сайта | `browser::source_doc` (Ctrl+U), `Settings::zoom` по хосту (Ctrl +, -, 0) |
| плитки быстрого доступа | Плитки "Часто посещаемые" на `surf://welcome` (по числу посещений) |
| загрузки, PDF, снимок, DNT, прокси, user agent, звук вкладки, значки сайтов | Не перенесены (у вызова загрузки в ядре нет таких параметров) |

## Возможности

- Вкладки (Ctrl+T, Ctrl+W, Ctrl+Tab), приватные вкладки (Ctrl+Shift+P: история не пишется).
  Сессия сохраняется и восстанавливается, если включено "открывать вкладки с прошлого раза".
- История (Ctrl+H), закладки (Ctrl+D), настройки, защита, справка, о программе:
  `surf://history`, `surf://bookmarks`, `surf://settings`, `surf://protection`, `surf://help`,
  `surf://about`, `surf://welcome`. Ссылки вида `surf://do/set/<ключ>/<значение>` меняют настройки.
- Настройки: язык (ru, en), тема страниц (тёмная, светлая), цвет акцента, поисковая система
  (Google, Яндекс, DuckDuckGo, Bing), история, восстановление сессии, блокировка трекеров,
  загрузка картинок.
- Блокировка трекеров: запросы к доменам из списка (страницы и картинки) отклоняются и
  считаются на `surf://protection`. Скрипты не выполняются.
- Поиск по странице (Ctrl+F), режим чтения, исходный код, масштаб для каждого хоста.

## Отрисовка

- CSS: `margin`, `padding` (все записи), `width`, `max-width`, `line-height`, `margin: 0 auto`,
  `display: inline`, `inline-block`, `block`, `flex` (строка), `flex-direction`,
  `justify-content: center`. Отступы у inline-элементов разводят ссылки в одной строке. Flex-строка
  или список с inline-пунктами идёт вдоль строки и переносится; если внутри блоки, пункты
  становятся ячейками одной строки таблицы. Комбинаторы, селекторы атрибутов, псевдоклассы и
  `@media` по-прежнему игнорируются.
- Формы: `<input type=search|text|password>`, `<textarea cols rows>`, подсказка в поле, CSS-ширина.
  Только GET.
- Ответы: gzip распаковывается, если тело начинается с заголовка gzip; в движке есть zlib и
  чистый inflate (`inflate.rs`). Вызов ядра не шлёт `Accept-Encoding`, поэтому сервера обычно
  отдают тело без сжатия.
- Картинки: PNG (все типы цвета и глубины, палитра, `tRNS`, Adam7, свой inflate), в том числе из
  `data:`. До 12 картинок на странице, по одной за кадр после показа страницы. Масштабируются по
  атрибутам `width`/`height` или CSS-ширине. JPEG, GIF, WebP и SVG показывают альтернативный текст.

## Тесты

```
cargo +stable-x86_64-pc-windows-gnu test --release --manifest-path apps/surf-engine/Cargo.toml
```

Запускать из каталога вне `apps/` (иначе подхватится цель из `apps/.cargo`).
