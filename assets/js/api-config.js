'use strict';

window.API_BASE_URL = '';
window.apiFetch = (path, options = {}) => {
    const baseUrl = String(window.API_BASE_URL || '').replace(/\/+$/, '');
    return fetch(`${baseUrl}${path}`, { ...options, credentials: 'include' });
};
