// SPDX-License-Identifier: AGPL-3.0-only
//! Interface strings, Russian and English (the key set follows the Python Surf's `i18n.py`).

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    Ru,
    En,
}

impl Lang {
    pub fn code(self) -> &'static str { match self { Lang::Ru => "ru", Lang::En => "en" } }
    pub fn from_code(s: &str) -> Lang { if s == "ru" { Lang::Ru } else { Lang::En } }
}

/// (key, ru, en)
const T: &[(&str, &str, &str)] = &[
    ("address", "Поиск или адрес сайта", "Search or enter address"),
    ("back", "Назад", "Back"),
    ("forward", "Вперёд", "Forward"),
    ("reload", "Обновить", "Reload"),
    ("home", "Домой", "Home"),
    ("go", "Перейти", "Go"),
    ("menu", "Меню", "Menu"),
    ("new_tab", "Новая вкладка", "New tab"),
    ("close_tab", "Закрыть вкладку", "Close tab"),
    ("private_tab", "Приватная вкладка", "Private tab"),
    ("private", "Приватно", "Private"),
    ("untitled", "Без названия", "Untitled"),
    ("find", "Найти на странице", "Find in page"),
    ("find_hint", "Текст на странице", "Text on this page"),
    ("find_of", "из", "of"),
    ("history", "Журнал", "History"),
    ("bookmarks", "Закладки", "Bookmarks"),
    ("add_bookmark", "Добавить в закладки", "Add bookmark"),
    ("del_bookmark", "Убрать из закладок", "Remove bookmark"),
    ("settings", "Настройки", "Settings"),
    ("protection", "Защита", "Protection"),
    ("help", "Справка", "Help"),
    ("about", "О программе", "About"),
    ("reader", "Режим чтения", "Reader mode"),
    ("source", "Исходный код", "Page source"),
    ("zoom_in", "Увеличить масштаб", "Zoom in"),
    ("zoom_out", "Уменьшить масштаб", "Zoom out"),
    ("zoom_reset", "Сбросить масштаб", "Reset zoom"),
    ("copy_url", "Копировать адрес", "Copy address"),
    ("loading", "Загрузка", "Loading"),
    ("error", "Ошибка", "Error"),
    ("bad_address", "Неверный адрес", "Not a valid address"),
    ("blocked", "Заблокировано защитой", "Blocked by protection"),
    ("welcome_sub", "Браузер для ospab.os", "Browser for ospab.os"),
    ("search", "Поиск", "Search"),
    ("top_sites", "Часто посещаемые", "Most visited"),
    ("no_sites", "Пока нет посещённых сайтов.", "No visited sites yet."),
    ("no_history", "История пуста.", "History is empty."),
    ("no_bookmarks", "Закладок нет.", "No bookmarks."),
    ("clear_history", "Очистить историю", "Clear history"),
    ("remove", "убрать", "remove"),
    ("visits", "посещ.", "visits"),
    ("language", "Язык", "Language"),
    ("theme", "Тема страниц", "Page theme"),
    ("as_system", "Как в системе", "Like the system"),
    ("stop", "Остановить", "Stop"),
    ("stopped", "Загрузка остановлена", "Loading stopped"),
    ("next_tab", "Следующая вкладка", "Next tab"),
    ("go_address", "Перейти к строке адреса", "Go to the address bar"),
    ("suggested", "Можно открыть", "Places to start"),
    ("err_title", "Страница не открылась", "The page did not open"),
    ("err_note", "Проверьте адрес и подключение к сети. Причина:", "Check the address and the network connection. The reason:"),
    ("try_again", "Попробовать ещё раз", "Try again"),
    ("no_fetch", "не запускается программа surf (пакет surf)", "the program surf (package surf) does not start"),
    ("js_title", "Эту страницу строят скрипты", "This page is built by its scripts"),
    ("js_note", "Сервер прислал пустую заготовку, которую заполняет JavaScript. Surf пока не выполняет скрипты, поэтому показывать нечего.", "The server sent an empty frame that JavaScript fills in. Surf does not run scripts yet, so there is nothing to show."),
    ("show_anyway", "Показать как есть", "Show it as it is"),
    ("no_page", "нет такой страницы", "no such page"),
    ("cannot_open", "Surf открывает только адреса http, https, about и surf", "Surf opens only http, https, about and surf addresses"),
    ("dark", "Тёмная", "Dark"),
    ("light", "Светлая", "Light"),
    ("accent", "Цвет акцента", "Accent colour"),
    ("search_engine", "Поисковая система", "Search engine"),
    ("homepage", "Домашняя страница", "Home page"),
    ("save_history", "Сохранять историю", "Save history"),
    ("restore_session", "Открывать вкладки с прошлого раза", "Restore tabs on start"),
    ("block_trackers", "Блокировать рекламные и аналитические трекеры", "Block ad and analytics trackers"),
    ("load_images", "Загружать картинки", "Load images"),
    ("on", "вкл", "on"),
    ("off", "выкл", "off"),
    ("blocked_total", "Заблокировано запросов", "Requests blocked"),
    ("blocked_none", "Пока ничего не заблокировано.", "Nothing blocked yet."),
    ("blocked_list", "Список блокировки", "Block list"),
    ("prot_note", "Блокируются запросы к известным рекламным и аналитическим доменам и всем их поддоменам. Скрипты не выполняются вовсе, поэтому слежка через JavaScript невозможна.", "Requests to known ad and analytics domains and all their subdomains are blocked. Scripts are never run, so JavaScript tracking cannot happen."),
    ("help_text", "Адрес или поисковый запрос вводится в строке сверху. Средняя кнопка мыши закрывает вкладку. JavaScript не поддерживается.", "Type an address or a search in the bar on top. The middle mouse button closes a tab. JavaScript is not supported."),
    ("about_text", "Свой движок (HTML, CSS, вёрстка, PNG) на Rust, без JavaScript. Интерфейс и настройки повторяют браузер surf на PyQt.", "Own engine (HTML, CSS, layout, PNG) in Rust, no JavaScript. The interface and settings follow the PyQt surf browser."),
    ("status_ready", "Введите адрес", "Enter an address"),
    ("bm", "Закладка", "Bookmark"),
    ("bm_on", "В закладках", "Bookmarked"),
    ("status_images", "Картинки", "Images"),
    ("saved","Сохранено", "Saved"),
    ("file_saved", "Файл сохранён", "File saved"),
];

pub fn tr(lang: Lang, key: &str) -> &'static str {
    for &(k, ru, en) in T {
        if k == key { return if lang == Lang::Ru { ru } else { en }; }
    }
    "?"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_languages_and_missing_key() {
        assert_eq!(tr(Lang::En, "back"), "Back");
        assert_eq!(tr(Lang::Ru, "back"), "Назад");
        assert_eq!(tr(Lang::En, "nonsense"), "?");
        assert_eq!(Lang::from_code("en"), Lang::En);
    }
}
