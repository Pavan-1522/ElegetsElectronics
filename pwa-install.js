(function () {
  if ('serviceWorker' in navigator) {
    window.addEventListener('load', () => {
      navigator.serviceWorker.register('/sw.js').catch(() => {});
    });
  }

  let deferredPrompt = null;
  const isStandalone = window.matchMedia('(display-mode: standalone)').matches || window.navigator.standalone === true;
  const isIos = /iPad|iPhone|iPod/.test(navigator.userAgent) && !window.MSStream;

  function showInstallButtons(visible) {
    document.querySelectorAll('[data-pwa-install]').forEach((btn) => {
      btn.style.display = visible ? 'inline-flex' : 'none';
    });
  }

  window.addEventListener('beforeinstallprompt', (e) => {
    e.preventDefault();
    deferredPrompt = e;
    if (!isStandalone) showInstallButtons(true);
  });

  window.addEventListener('appinstalled', () => {
    deferredPrompt = null;
    showInstallButtons(false);
  });

  document.addEventListener('DOMContentLoaded', () => {
    if (!isStandalone && isIos) {
      showInstallButtons(true);
    }
    document.querySelectorAll('[data-pwa-install]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        if (deferredPrompt) {
          deferredPrompt.prompt();
          await deferredPrompt.userChoice;
          deferredPrompt = null;
          showInstallButtons(false);
        } else if (isIos) {
          alert('To install Elegets App on iPhone/iPad: tap the Share button in Safari and choose "Add to Home Screen".');
        }
      });
    });
  });

  window.ElegetsPWA = {
    canInstall: () => Boolean(deferredPrompt) || (isIos && !isStandalone)
  };
})();
