// Where the console gets its data. On its own server that is the Marsad API. The project page marks <html> with
// data-demo and gets the made-up company of demo-data.js, with no server behind it.
window.API = (function () {
  const demo = document.documentElement.hasAttribute('data-demo') ? window.DEMO : null;
  const local = location.protocol === 'file:' || ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname);
  // ?api=http://localhost:8000 points the page at another server. Only a page opened on this machine listens to it,
  // because a link to a real server could otherwise send a password somewhere else.
  const base = (local && new URLSearchParams(location.search).get('api')) || location.origin;
  const user = { token: '', role: '', name: '' };

  async function call(path, { method = 'GET', body, form } = {}) {
    const headers = {};
    if (user.token) headers.Authorization = 'Bearer ' + user.token;
    if (body) headers['Content-Type'] = 'application/json';
    let res;
    try {
      res = await fetch(base + path, { method, headers, body: form || (body && JSON.stringify(body)) });
    } catch (e) {
      throw new Error('The server does not answer.');
    }
    if (res.status === 401 && user.token) throw new Error('Your session has ended. Sign in again.');
    if (!res.ok) {
      const said = await res.json().catch(() => ({}));
      const err = new Error(typeof said.detail === 'string' ? said.detail : 'The server answered with an error (' + res.status + ').');
      err.status = res.status;
      throw err;
    }
    return res.status === 204 ? null : res.json();
  }

  return {
    demo: Boolean(demo),
    user,
    canWrite: () => Boolean(demo) || user.role === 'analyst' || user.role === 'admin',

    async login(email, password) {
      const got = await call('/api/auth/login', { method: 'POST', form: new URLSearchParams({ username: email, password }) });
      Object.assign(user, { token: got.access_token, role: got.role, name: got.full_name });
    },
    async overview() { return demo ? demo.overview() : call('/api/dashboard'); },
    async findings() { return demo ? demo.findings() : call('/api/findings'); },
    async assets() { return demo ? demo.assets() : call('/api/assets'); },
    async setStatus(id, status) { return demo ? demo.setStatus(id, status) : call('/api/findings/' + id + '/status', { method: 'PATCH', body: { status } }); },
    async read(file) {
      const form = new FormData();
      form.append('file', file);
      return call('/api/findings/import', { method: 'POST', form });
    },
  };
})();
