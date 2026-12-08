'use strict';

const isLocalHost = ['localhost', '127.0.0.1', '[::1]'].includes(window.location.hostname);
window.API_BASE_URL = isLocalHost ? '' : 'https://sa02-ws-ti-22.tail6d898e.ts.net';
window.apiFetch = (path, options = {}) => {
    const baseUrl = String(window.API_BASE_URL || '').replace(/\/+$/, '');
    return fetch(`${baseUrl}${path}`, { ...options, credentials: 'include' });
};
