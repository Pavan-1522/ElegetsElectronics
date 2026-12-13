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

    const ADMIN_API_URL = 'https://oborglvlgafnglzqczot.supabase.co/functions/v1/admin-api';

    function getAdminToken() {
        if (auth.currentUser) {
            return auth.currentUser.getIdToken();
        }
        return new Promise((resolve, reject) => {
            const timer = setTimeout(() => {
                unsub();
                reject(new Error('Admin authentication timed out. Please sign in again.'));
            }, 8000);
            const unsub = auth.onAuthStateChanged((user) => {
                clearTimeout(timer);
                unsub();
                if (user && isAuthorizedAdmin(user)) {
                    user.getIdToken().then(resolve, reject);
                } else {
                    reject(new Error('Admin session not authenticated.'));
                }
            });
        });
    }

    function createAdminClient() {
        return {
            from(table) {
                const req = {
                    table,
                    op: 'select',
                    select: '*',
                    selectOptions: null,
                    filters: [],
                    order: null,
                    single: null,
                    payload: null,
                    upsertOptions: null
                };

                const builder = {
                    select(cols = '*', opts = null) {
                        if (req.op === 'select') {
                            req.select = cols;
                            req.selectOptions = opts;
                        } else {
                            req.select = cols;
                        }
                        return builder;
                    },
                    insert(payload) {
                        req.op = 'insert';
                        req.payload = payload;
                        req.select = null;
                        return builder;
                    },
                    update(payload) {
                        req.op = 'update';
                        req.payload = payload;
                        req.select = null;
                        return builder;
                    },
                    upsert(payload, opts = null) {
                        req.op = 'upsert';
                        req.payload = payload;
                        req.upsertOptions = opts;
                        req.select = null;
                        return builder;
                    },
                    delete() {
                        req.op = 'delete';
                        req.select = null;
                        return builder;
                    },
                    eq(column, value) {
                        req.filters.push({ type: 'eq', column, value });
                        return builder;
                    },
                    ilike(column, value) {
                        req.filters.push({ type: 'ilike', column, value });
                        return builder;
                    },
                    order(column, opts = {}) {
                        req.order = { column, ascending: opts.ascending !== false };
                        return builder;
                    },
                    single() {
                        req.single = 'single';
                        return builder;
                    },
                    maybeSingle() {
                        req.single = 'maybeSingle';
                        return builder;
                    },
                    async exec() {
                        try {
                            const token = await getAdminToken();
                            const res = await fetch(ADMIN_API_URL, {
                                method: 'POST',
                                headers: {
                                    'Content-Type': 'application/json',
                                    'Authorization': 'Bearer ' + token
                                },
                                body: JSON.stringify(req)
                            });
                            const json = await res.json().catch(() => ({
                                data: null,
                                error: { message: 'Invalid response from admin-api' }
                            }));
                            return {
                                data: json.data ?? null,
                                error: json.error ?? (res.ok ? null : { message: `HTTP ${res.status}` }),
                                count: json.count ?? null
                            };
                        } catch (err) {
                            return { data: null, error: { message: err.message || 'Admin API request failed' }, count: null };
                        }
                    },
                    then(onFulfilled, onRejected) {
                        return builder.exec().then(onFulfilled, onRejected);
                    }
                };
                return builder;
            }
        };
    }

    window.ElegetsAuth = {
        auth,
        recordLoginSession,
        clearLoginSession,
        isWithinSevenDays,
        isAuthorizedAdmin,
        logout,
        createAdminClient
    };
})();
