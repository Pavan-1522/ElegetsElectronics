(function () {
  const SUPABASE_URL = 'https://oborglvlgafnglzqczot.supabase.co';
  const SUPABASE_ANON_KEY = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6Im9ib3JnbHZsZ2FmbmdsenFjem90Iiwicm9sZSI6ImFub24iLCJpYXQiOjE3NTI5MjE2MzEsImV4cCI6MjA2ODQ5NzYzMX0.dDt-_pcuEcyuvBlNvpMCspPXW04AU-KeFjIpQcWXXXk';
  const SHOP_USER_API = `${SUPABASE_URL}/functions/v1/shop-user-api`;
  const SHOP_ADMIN_API = `${SUPABASE_URL}/functions/v1/shop-admin-api`;

  const FIREBASE_CONFIG = {
    apiKey: "AIzaSyA8HrBYrVvqv3MqbXAMPhh2XSEyu4gdjNs",
    authDomain: "elegets-ai.firebaseapp.com",
    databaseURL: "https://elegets-ai-default-rtdb.firebaseio.com",
    projectId: "elegets-ai",
    storageBucket: "elegets-ai.firebasestorage.app",
    messagingSenderId: "322707906102",
    appId: "1:322707906102:web:32bfa054c3dd370c890297",
    measurementId: "G-TMG681SETX"
  };

  let fbAuth = null;
  if (typeof firebase !== 'undefined') {
    if (!firebase.apps.length) {
      firebase.initializeApp(FIREBASE_CONFIG);
    }
    fbAuth = firebase.auth();
  }

  let sbClient = null;
  if (typeof window.supabase !== 'undefined') {
    sbClient = window.supabase.createClient(SUPABASE_URL, SUPABASE_ANON_KEY);
  }

  function esc(str) {
    const d = document.createElement('div');
    d.textContent = str == null ? '' : String(str);
    return d.innerHTML;
  }

  function safeUrl(url) {
    if (!url) return '';
    try {
      const p = new URL(url, window.location.origin);
      return ['http:', 'https:'].includes(p.protocol) ? p.href : '';
    } catch {
      return '';
    }
  }

  function inr(num) {
    const n = Number(num || 0);
    return '₹' + n.toLocaleString('en-IN', { minimumFractionDigits: 0, maximumFractionDigits: 2 });
  }

  function getFirebaseToken() {
    if (!fbAuth) return Promise.reject(new Error('Firebase Auth SDK not loaded'));
    if (fbAuth.currentUser) return fbAuth.currentUser.getIdToken();
    return new Promise((resolve, reject) => {
      const t = setTimeout(() => {
        unsub();
        reject(new Error('Please sign in to continue.'));
      }, 6000);
      const unsub = fbAuth.onAuthStateChanged((user) => {
        clearTimeout(t);
        unsub();
        if (user) user.getIdToken().then(resolve, reject);
        else reject(new Error('Please sign in to continue.'));
      });
    });
  }

  async function callUserApi(payload) {
    const token = await getFirebaseToken();
    const res = await fetch(SHOP_USER_API, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': 'Bearer ' + token
      },
      body: JSON.stringify(payload)
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
    return data;
  }

  async function callAdminApi(payload) {
    const token = await getFirebaseToken();
    const res = await fetch(SHOP_ADMIN_API, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': 'Bearer ' + token
      },
      body: JSON.stringify(payload)
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `Admin request failed (${res.status})`);
    return data;
  }

  window.ElegetsShop = {
    SUPABASE_URL,
    SHOP_USER_API,
    SHOP_ADMIN_API,
    supabase: sbClient,
    auth: fbAuth,
    esc,
    safeUrl,
    inr,
    callUserApi,
    callAdminApi
  };
})();
