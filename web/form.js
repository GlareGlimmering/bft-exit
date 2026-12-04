'use strict';

const tr = (en, zh) => document.documentElement.lang === 'zh-CN' ? zh : en;

const languageMenu = document.querySelector('[data-language-menu]');
if (languageMenu) {
  document.addEventListener('click', event => {
    if (languageMenu.open && !languageMenu.contains(event.target)) languageMenu.open = false;
  });
  languageMenu.addEventListener('keydown', event => {
    if (event.key !== 'Escape' || !languageMenu.open) return;
    languageMenu.open = false;
    languageMenu.querySelector('summary').focus();
  });
}

document.addEventListener('click', event => {
  const open = event.target.closest('[data-open-dialog]');
  if (open) document.getElementById(open.dataset.openDialog)?.showModal();
  const close = event.target.closest('[data-close-dialog]');
  if (close) close.closest('dialog').close();
  const rotate = event.target.closest('[data-rotate-uuid]');
  if (rotate) {
    const requested = rotate.form.elements['rotate-uuid'];
    const uuid = rotate.form.querySelector('[data-current-uuid]');
    requested.value = requested.value === '1' ? '0' : '1';
    uuid.value = requested.value === '1' ? rotate.form.elements['candidate-uuid'].value : uuid.defaultValue;
    rotate.textContent = requested.value === '1' ? tr("Cancel rotation", "取消轮换") : tr("Rotate UUID", "随机轮换");
  }
});

function randomHex(size) {
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(size));
  return Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
}

document.querySelector('[data-generate-hy2]')?.addEventListener('click', event => {
  const form = event.currentTarget.form;
  const input = form.elements['hy2-identities'];
  const error = form.querySelector('[role=alert]');
  try {
    const line = 'relay-' + randomHex(8) + ':' + randomHex(32);
    const previous = input.value.trimEnd();
    const prefix = previous ? previous + '\n' : '';
    if (prefix.length + line.length > input.maxLength) {
      throw new Error(tr('The credential field is full.', '凭据输入区已满。'));
    }
    input.value = prefix + line;
    input.focus();
    input.setSelectionRange(prefix.length, input.value.length);
    error.hidden = true;
    error.textContent = '';
  } catch (failure) {
    error.textContent = typeof globalThis.crypto?.getRandomValues === 'function'
      ? failure.message
      : tr('Secure random generation is unavailable. Open the panel in a supported browser.',
        '无法使用安全随机数，请用支持该功能的浏览器打开面板。');
    error.hidden = false;
  }
});

function updateCertFields(select) {
  const custom = select.form.querySelector('[data-tls-custom]');
  const enabled = select.value === 'custom';
  custom.hidden = !enabled;
  for (const input of custom.querySelectorAll('input')) {
    input.disabled = !enabled;
    input.required = enabled && input.hasAttribute('data-tls-required');
  }
}

document.querySelectorAll('[data-tls-source]').forEach(updateCertFields);
document.addEventListener('change', event => {
  if (event.target.matches('[data-tls-source]')) updateCertFields(event.target);
});

const copyFeedback = document.querySelector('[data-copy-feedback]');
let copyTimeout;
let previousCopy;
for (const button of document.querySelectorAll('[data-copy-value]')) {
  button.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(button.dataset.copyValue);
      clearTimeout(copyTimeout);
      previousCopy?.removeAttribute('data-copied');
      previousCopy = button;
      button.setAttribute('data-copied', '');
      copyFeedback.textContent = tr("Copied", "已复制");
      copyTimeout = setTimeout(() => {
        button.removeAttribute('data-copied');
        copyFeedback.textContent = '';
      }, 1600);
    } catch (_) {
      window.prompt(tr("Copy this value", "请复制"), button.dataset.copyValue);
    }
  });
}

for (const zone of document.querySelectorAll('.file-drop')) {
  const input = zone.querySelector('input');
  const name = zone.querySelector('[data-file-name]');
  input.addEventListener('change', () => {
    name.textContent = input.files[0]?.name || tr("or drop one file", "或拖入一个文件");
  });
  zone.addEventListener('dragover', event => {
    if (!event.dataTransfer.types.includes('Files')) return;
    event.preventDefault();
    if (!input.disabled) zone.setAttribute('data-dragging', '');
  });
  zone.addEventListener('dragleave', event => {
    if (!zone.contains(event.relatedTarget)) zone.removeAttribute('data-dragging');
  });
  zone.addEventListener('drop', event => {
    event.preventDefault();
    zone.removeAttribute('data-dragging');
    if (input.disabled) return;
    if (event.dataTransfer.files.length !== 1) {
      name.textContent = tr("Choose one file per field", "每个区域请选择一个文件");
      return;
    }
    input.files = event.dataTransfer.files;
    input.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

document.addEventListener('submit', async event => {
  const button = event.submitter;
  if (!button) return;
  if (button.dataset.confirm && !window.confirm(button.dataset.confirm)) {
    event.preventDefault();
    return;
  }
  if (button.hasAttribute('data-start')) {
    event.target.querySelector('.pending')?.removeAttribute('hidden');
    button.setAttribute('aria-busy', 'true');
  }
  const form = event.target;
  if (!form.hasAttribute('data-dialog-form')) return;
  event.preventDefault();
  const error = form.querySelector('[role=alert]');
  const data = new FormData(form);
  data.append(button.name, button.value);
  const body = form.enctype === 'multipart/form-data' ? data : new URLSearchParams(data);
  button.disabled = true;
  error.hidden = true;
  error.textContent = '';
  try {
    // The submit button is named action, so form.action can resolve to a DOM element.
    const url = form.getAttribute('action') || window.location.href;
    const result = await fetch(url, { method: 'POST', body });
    if (result.redirected) {
      window.location.assign(result.url);
      return;
    }
    const page = new DOMParser().parseFromString(await result.text(), 'text/html');
    error.textContent = page.querySelector('main > [role=alert]')?.textContent ||
      (result.status === 401 || result.status === 403
        ? tr("Refresh and try again (HTTP ", "请求校验失败，请刷新页面后重试（HTTP ") + result.status + '）。'
        : tr("Could not save (HTTP ", "保存失败（HTTP ") + result.status + '）。');
  } catch (_) {
    error.textContent = tr("Could not reach the panel. Try again.", "无法连接面板，请重试。");
  } finally {
    button.disabled = false;
    if (error.textContent) error.hidden = false;
  }
});
