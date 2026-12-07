(function () {
    const firebaseConfig = {
        apiKey: "AIzaSyA8HrBYrVvqv3MqbXAMPhh2XSEyu4gdjNs",
        authDomain: "elegets-ai.firebaseapp.com",
        databaseURL: "https://elegets-ai-default-rtdb.firebaseio.com",
        projectId: "elegets-ai",
        storageBucket: "elegets-ai.firebasestorage.app",
        messagingSenderId: "322707906102",
        appId: "1:322707906102:web:32bfa054c3dd370c890297",
        measurementId: "G-TMG681SETX"
    };

    const SESSION_KEY = 'elegets_admin_login_at';
    const SEVEN_DAYS_MS = 7 * 24 * 60 * 60 * 1000;
    const ALLOWED_ADMIN_EMAILS = [
        'contact.elegets@gmail.com',
        'internships.elegets@gmail.com',
        'pavankumarmadeti143@gmail.com'
    ].map(e => e.toLowerCase());
    const isLoginPage = /(?:^|\/)login\.html(?:$|\?)/i.test(window.location.pathname);

    if (!isLoginPage) {
        document.documentElement.style.visibility = 'hidden';
    }

    if (!window.firebase) {
        console.error('Firebase SDK not loaded before admin-auth.js');
        return;
    }

    if (!firebase.apps.length) {
        firebase.initializeApp(firebaseConfig);
    }

    const auth = firebase.auth();
    auth.setPersistence(firebase.auth.Auth.Persistence.LOCAL).catch(() => { });

    const getSessionTimestamp = () => {
        const raw = localStorage.getItem(SESSION_KEY);
        const ts = Number(raw);
        return Number.isFinite(ts) && ts > 0 ? ts : 0;
    };

    const isWithinSevenDays = () => {
        const ts = getSessionTimestamp();
        if (!ts) return false;
        return (Date.now() - ts) <= SEVEN_DAYS_MS;
    };

    const isAuthorizedAdmin = (user) => {
        const email = (user && user.email ? user.email : '').trim().toLowerCase();
        return Boolean(email && ALLOWED_ADMIN_EMAILS.includes(email));
    };

    const recordLoginSession = () => {
        localStorage.setItem(SESSION_KEY, String(Date.now()));
    };

    const clearLoginSession = () => {
        localStorage.removeItem(SESSION_KEY);
    };

    const redirectToLogin = (reason) => {
        if (isLoginPage) return;
        const page = window.location.pathname.split('/').pop() || 'index.html';
        const query = window.location.search || '';
        const target = encodeURIComponent(page + query);
        const reasonParam = reason ? `&reason=${encodeURIComponent(reason)}` : '';
        window.location.replace(`login.html?redirect=${target}${reasonParam}`);
    };

    const logout = async () => {
        clearLoginSession();
        try {
            await auth.signOut();
        } catch (e) {
            console.warn('Sign out error:', e);
        }
        window.location.replace('login.html');
    };

    const bindAdminUI = (user) => {
        const email = user.email || 'Admin';
        const name = user.displayName || email.split('@')[0];
        const ts = getSessionTimestamp();
        const expiresAt = ts ? new Date(ts + SEVEN_DAYS_MS).toLocaleDateString('en-IN', {
            day: '2-digit', month: 'short', year: 'numeric'
        }) : '';

        document.querySelectorAll('[data-admin-email]').forEach(el => { el.textContent = email; });
        document.querySelectorAll('[data-admin-name]').forEach(el => { el.textContent = name; });
        document.querySelectorAll('[data-admin-session-exp]').forEach(el => {
            el.textContent = expiresAt ? `Session valid until ${expiresAt}` : '';
        });
        document.querySelectorAll('[data-admin-logout]').forEach(btn => {
            if (!btn.dataset.boundLogout) {
                btn.dataset.boundLogout = '1';
                btn.addEventListener('click', (e) => {
                    e.preventDefault();
                    logout();
                });
            }
        });
    };

    auth.onAuthStateChanged(async (user) => {
        if (isLoginPage) {
            if (user && isAuthorizedAdmin(user) && isWithinSevenDays()) {
                const params = new URLSearchParams(window.location.search);
                const dest = params.get('redirect') || 'index.html';
                window.location.replace(dest);
            }
            return;
        }

        if (!user) {
            clearLoginSession();
            redirectToLogin('auth_required');
            return;
        }

        if (!isAuthorizedAdmin(user)) {
            clearLoginSession();
            try { await auth.signOut(); } catch (_) { }
            redirectToLogin('unauthorized');
            return;
        }

        if (!isWithinSevenDays()) {
            clearLoginSession();
            try { await auth.signOut(); } catch (_) { }
            redirectToLogin('session_expired');
            return;
        }

        document.documentElement.style.visibility = 'visible';
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', () => bindAdminUI(user), { once: true });
        } else {
            bindAdminUI(user);
        }
    });

    window.ElegetsAuth = {
        auth,
        recordLoginSession,
        clearLoginSession,
        isWithinSevenDays,
        isAuthorizedAdmin,
        logout
    };
})();
