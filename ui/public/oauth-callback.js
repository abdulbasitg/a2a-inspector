// Authorization servers redirect here after a sign-in. This page passes the code on to the inspector's
// API: a request from the page carries the session cookie, which the redirect from another site doesn't.
(async () => {
  const status = document.getElementById('status');
  const params = new URLSearchParams(location.search);
  // The code is good for one use; don't leave it in the address bar and history.
  history.replaceState(null, '', location.pathname);
  const text = (name) => params.get(name) ?? '';
  try {
    const resp = await fetch('/api/oauth/callback', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'same-origin',
      body: JSON.stringify({ state: text('state'), code: text('code'), error: text('error'), errorDescription: text('error_description') }),
    });
    const body = await resp.json();
    const error = resp.ok ? body.error : (body.error?.message ?? resp.statusText);
    status.textContent = error || 'Signed in. You can close this window and go back to the inspector.';
    if (!error) window.close();
  } catch {
    status.textContent = "Couldn't reach the inspector. Is it still running?";
  }
})();
