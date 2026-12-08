// app/web/static/js/app.js

document.addEventListener('DOMContentLoaded', () => {
    // ==========================================
    // 1. ПЕРЕКЛЮЧАТЕЛЬ ТЕМЫ
    // ==========================================
    const themeToggle = document.getElementById('theme-toggle');
    const htmlTag = document.documentElement;

    if (themeToggle) {
        themeToggle.addEventListener('click', (e) => {
            e.preventDefault();
            const currentTheme = htmlTag.getAttribute('data-theme') || 'light';
            const newTheme = currentTheme === 'dark' ? 'light' : 'dark';

            htmlTag.setAttribute('data-theme', newTheme);
            // Сохраняем на 1 год
            document.cookie = `theme=${newTheme}; path=/; max-age=31536000; SameSite=Lax`;
        });
    }

    // ==========================================
    // 2. LIVE-ПОИСК В АДМИНКЕ
    // ==========================================
    const searchInput = document.getElementById('user-search');
    if (searchInput) {
        let debounceTimer;
        searchInput.addEventListener('input', () => {
            clearTimeout(debounceTimer);
            debounceTimer = setTimeout(async () => {
                const q = searchInput.value;
                // Отправляем partial=1, чтобы сервер вернул только таблицу
                const url = `/web/admin/users?q=${encodeURIComponent(q)}&partial=1`;

                try {
                    const response = await fetch(url);
                    if (!response.ok) throw new Error('Network response was not ok');
                    const html = await response.text();

                    const container = document.getElementById('users-table-container');
                    if (container) {
                        container.innerHTML = html;
                    }
                } catch (err) {
                    console.error("Ошибка live-поиска:", err);
                }
            }, 300); // Задержка 300мс
        });
    }

    // ==========================================
    // 3. АВТООБНОВЛЕНИЕ СЧЕТЧИКОВ НА ДАШБОРДЕ
    // ==========================================
    const statsContainer = document.getElementById('dashboard-stats');
    if (statsContainer) {
        setInterval(async () => {
            try {
                const response = await fetch('/web/admin/stats');
                if (!response.ok) return;
                const data = await response.json();

                const usersEl = document.getElementById('stat-users');
                const clientsEl = document.getElementById('stat-clients');
                const sessionsEl = document.getElementById('stat-sessions');

                if (usersEl) usersEl.innerText = data.users;
                if (clientsEl) clientsEl.innerText = data.clients;
                if (sessionsEl) sessionsEl.innerText = data.active_sessions;
            } catch (err) {
                console.error("Ошибка обновления статистики:", err);
            }
        }, 30000); // Каждые 30 секунд
    }
});