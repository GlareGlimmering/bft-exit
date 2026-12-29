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
  if (open && !open.disabled) {
    if (open.hasAttribute('data-switch-dialog')) open.closest('dialog')?.close();
    document.getElementById(open.dataset.openDialog)?.showModal();
  }
  const close = event.target.closest('[data-close-dialog]');
  if (close && !close.closest("dialog").querySelector("[data-dialog-form][aria-busy=true]")) close.closest('dialog').close();
  const rotate = event.target.closest('[data-rotate-uuid]');
  if (rotate) {
    const requested = rotate.form.elements['rotate-uuid'];
    const uuid = rotate.form.querySelector('[data-current-uuid]');
    requested.value = requested.value === '1' ? '0' : '1';
    uuid.value = requested.value === '1' ? rotate.form.elements['candidate-uuid'].value : uuid.defaultValue;
    rotate.textContent = requested.value === '1' ? tr("Cancel rotation", "取消轮换") : tr("Rotate UUID", "随机轮换");
  }
});

for (const button of document.querySelectorAll('[data-rotate-peer-key]')) {
  const form = button.form;
  const key = form.elements.key;
  const hint = form.querySelector('[data-rotate-peer-hint]');
  const reset = () => {
    key.readOnly = true;
    key.value = key.defaultValue;
    hint.hidden = true;
    button.textContent = tr('Rotate key', '更换公钥');
    button.setAttribute('aria-expanded', 'false');
  };
  button.setAttribute('aria-expanded', 'false');
  button.addEventListener('click', () => {
    if (!key.readOnly) {
      reset();
      return;
    }
    key.readOnly = false;
    key.value = '';
    hint.hidden = false;
    button.textContent = tr('Cancel rotation', '取消轮换');
    button.setAttribute('aria-expanded', 'true');
    key.focus();
  });
  form.closest('dialog').addEventListener('close', reset);
}

for (const editor of document.querySelectorAll('[data-peer-sources]')) {
  const saved = editor.querySelector('[name="sources"]');
  const list = editor.querySelector('[data-source-list]');
  const input = editor.querySelector('[data-source-input]');
  const error = editor.querySelector('[data-source-error]');
  const initialSources = saved.value;
  const initialShaped = editor.dataset.shaped.split(/\s+/).filter(Boolean);
  const shaped = new Set(initialShaped);
  const addresses = new Set(saved.value.split(/\s+/).filter(Boolean));

  editor.closest('dialog').addEventListener('close', () => {
    shaped.clear();
    initialShaped.forEach(address => shaped.add(address));
    addresses.clear();
    initialSources.split(/\s+/).filter(Boolean).forEach(address => addresses.add(address));
    input.value = '';
    error.hidden = true;
    render();
  });

  function render() {
    saved.value = [...addresses].join(' ');
    list.replaceChildren();
    for (const address of addresses) {
      const row = document.createElement('div');
      row.className = 'credential-row';
      const label = document.createElement('code');
      label.textContent = address;
      const remove = document.createElement('button');
      remove.type = 'button';
      remove.className = 'quiet';
      remove.textContent = tr('Remove', '移除');
      remove.setAttribute('aria-label', tr('Remove ', '移除 ') + address);
      remove.addEventListener('click', () => {
        shaped.delete(address);
        addresses.delete(address);
        render();
        input.focus();
      });
      const choice = document.createElement('label');
      choice.className = 'check';
      const toggle = document.createElement('input');
      toggle.type = 'checkbox';
      toggle.name = 'shape';
      toggle.value = address;
      toggle.checked = shaped.has(address);
      const caption = tr('Smooth downloads', '下行整形');
      toggle.setAttribute('aria-label', caption + ' ' + address);
      toggle.addEventListener('change', () => {
        if (toggle.checked) shaped.add(address);
        else shaped.delete(address);
      });
      choice.append(toggle, caption);
      row.append(label, choice, remove);
      list.append(row);
    }
  }

  function add() {
    const value = input.value.trim();
    const match = /^(\d{1,3}(?:\.\d{1,3}){3})(?:\/32)?$/.exec(value);
    const parts = match?.[1].split('.').map(Number);
    const isPrivate = parts && (parts[0] === 10 || (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) || (parts[0] === 192 && parts[1] === 168));
    const address = parts && parts.join('.') + '/32';
    let message = '';
    if (!isPrivate || parts.some(part => part > 255))
      message = tr('Enter a private IPv4 address with an optional /32 suffix.', '请输入私有 IPv4 地址，可省略 /32。');
    else if (addresses.has(address))
      message = tr('This address is already listed.', '这个地址已添加。');
    else if (addresses.size >= 32)
      message = tr('A peer can hold up to 32 device addresses.', '一个 Peer 最多可添加 32 台设备的地址。');
    error.textContent = message;
    error.hidden = !message;
    if (message) {
      input.focus();
      return false;
    }
    addresses.add(address);
    input.value = '';
    render();
    input.focus();
    return true;
  }

  editor.querySelector('[data-add-source]').addEventListener('click', add);
  input.addEventListener('keydown', event => {
    if (event.key === 'Enter' && !event.isComposing) {
      event.preventDefault();
      if (input.value.trim()) add();
    }
  });
  editor.closest('form').addEventListener('submit', event => {
    if (!input.value.trim()) return;
    if (!add()) {
      event.preventDefault();
      event.stopImmediatePropagation();
    }
  }, true);
  render();
}

function randomHex(size) {
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(size));
  return Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
}

for (const relayEditor of document.querySelectorAll('[data-hy2-editor]')) {
  const form = relayEditor.querySelector('form');
  const list = form.querySelector('[data-relay-list]');
  const preview = form.querySelector('[data-relay-preview]');
  const name = preview.querySelector('[data-relay-name]');
  const key = preview.querySelector('[data-relay-key]');
  const generate = form.querySelector('[data-generate-hy2]');
  const stage = form.querySelector('[data-stage-relay]');
  const pending = new Map();
  const empty = list.querySelector('[data-empty-relays]');
  const replace = form.elements['hy2-replace-identities'];
  const savedCount = list.querySelectorAll('[data-saved-relay]').length;
  const sync = () => {
    form.elements['hy2-identities'].value = [...pending].map(([id, secret]) => id + ':' + secret).join('\n');
    if (empty) empty.hidden = pending.size > 0;
  };
  const clearPreview = () => {
    name.value = key.value = '';
    preview.hidden = true;
    stage.disabled = true;
  };
  const showError = message => {
    const error = form.querySelector('[role=alert]:not([data-source-error])');
    error.textContent = message;
    error.hidden = !message;
  };

  generate.addEventListener('click', () => {
    const total = pending.size + (replace?.checked ? 0 : savedCount);
    if (total >= 64) {
      showError(tr('The list already contains 64 credentials.', '凭据列表已达到 64 项。'));
      return;
    }
    try {
      name.value = 'relay-' + randomHex(8);
      key.value = randomHex(32);
      preview.hidden = false;
      stage.disabled = false;
      stage.focus();
      showError('');
    } catch (_) {
      clearPreview();
      showError(tr('Secure random generation is unavailable in this browser.',
        '此浏览器无法使用安全随机数。'));
    }
  });
  stage.addEventListener('click', () => {
    const id = name.value;
    if (!id || !key.value) return;
    const total = pending.size + (replace?.checked ? 0 : savedCount);
    if (total >= 64 || pending.has(id) || [...list.querySelectorAll('[data-copy-relay]')].some(row => row.dataset.copyRelay === id)) {
      showError(tr('The list is full or the identity already exists.', '列表已满或中转身份已存在。'));
      return;
    }
    const row = form.querySelector('[data-relay-row]').content.firstElementChild.cloneNode(true);
    row.querySelector('code').textContent = id;
    row.querySelector('[data-remove-relay]').addEventListener('click', () => {
      pending.delete(id);
      row.remove();
      sync();
      generate.focus();
    });
    pending.set(id, key.value);
    list.append(row);
    sync();
    clearPreview();
    showError('');
    generate.focus();
  });

  form.addEventListener('submit', event => {
    let message;
    if (!preview.hidden) {
      message = tr('Add the generated credential before saving.', '请先提交生成的凭据再保存。');
    } else if ((!savedCount || replace?.checked) && !pending.size) {
      message = tr('Generate and add at least one credential.', '请至少生成并提交一组凭据。');
    } else if (pending.size + (replace?.checked ? 0 : savedCount) > 64) {
      message = tr('The list can hold at most 64 credentials.', '凭据列表最多可保存 64 项。');
    }
    if (message) {
      event.preventDefault();
      event.stopPropagation();
      showError(message);
    }
  });

  relayEditor.addEventListener('close', () => {
    pending.clear();
    form.reset();
    for (const row of list.querySelectorAll('.credential-enter')) row.remove();
    sync();
    clearPreview();
    showError('');
  });

  for (const button of list.querySelectorAll('[data-copy-relay]')) {
    const label = button.querySelector('span');
    const copyLabel = label.textContent;
    let retryValue;
    let request;
    const resetCopy = () => {
      request?.abort();
      retryValue = undefined;
      label.textContent = copyLabel;
      button.disabled = false;
    };
    relayEditor.addEventListener('close', resetCopy);

    button.addEventListener('click', async () => {
      if (retryValue) {
        if (copyWithSelection(relayEditor, retryValue)) {
          resetCopy();
          showError('');
          markCopied(button);
        } else {
          showError(tr('Browser clipboard access is blocked.', '浏览器禁止访问剪贴板。'));
        }
        return;
      }

      const controller = new AbortController();
      request = controller;
      button.disabled = true;
      const body = new URLSearchParams({
        action: 'hy2-copy-credential',
        csrf: form.elements.csrf.value,
        revision: form.elements.revision.value,
        'hy2-id': form.elements['hy2-id'].value,
        'hy2-relay-name': button.dataset.copyRelay
      });
      const value = fetch('/', { method: 'POST', body, signal: controller.signal }).then(response => {
        if (!response.ok || response.redirected) throw new Error();
        return response.text();
      });
      try {
        const clipboard = navigator.clipboard;
        if (typeof ClipboardItem === 'function' && clipboard?.write) {
          const data = value.then(secret => new Blob([secret], { type: 'text/plain' }));
          await Promise.all([data, clipboard.write([new ClipboardItem({ 'text/plain': data })])]);
        } else {
          if (!clipboard) throw new Error();
          await clipboard.writeText(await value);
        }
        if (controller.signal.aborted) return;
        showError('');
        markCopied(button);
      } catch (_) {
        if (controller.signal.aborted) return;
        try {
          const secret = await value;
          if (controller.signal.aborted) return;
          if (copyWithSelection(relayEditor, secret)) {
            showError('');
            markCopied(button);
          } else {
            retryValue = secret;
            label.textContent = tr('Copy again', '再点一次复制');
            showError(tr('Click the copy button again to give the browser permission.',
              '请再点一次复制按钮，浏览器需要一次新的点击。'));
          }
        } catch (_) {
          if (!controller.signal.aborted) {
            showError(tr('Could not load the credential. Refresh the panel and try again.',
              '无法读取凭据，请刷新面板后重试。'));
          }
        }
      } finally {
        if (request === controller) button.disabled = false;
      }
    });
  }
}

function copyWithSelection(dialog, value) {
  const previous = document.activeElement;
  const input = document.createElement('textarea');
  input.className = 'clipboard-buffer';
  input.readOnly = true;
  input.value = value;
  dialog.append(input);
  try {
    input.select();
    return document.execCommand('copy');
  } catch (_) {
    return false;
  } finally {
    input.remove();
    previous?.focus();
  }
}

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
function markCopied(button) {
  clearTimeout(copyTimeout);
  previousCopy?.removeAttribute('data-copied');
  previousCopy = button;
  button.setAttribute('data-copied', '');
  copyFeedback.textContent = tr('Copied', '已复制');
  copyTimeout = setTimeout(() => {
    button.removeAttribute('data-copied');
    copyFeedback.textContent = '';
  }, 1600);
}

for (const button of document.querySelectorAll('[data-copy-value]')) {
  button.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(button.dataset.copyValue);
      markCopied(button);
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

for (const dialog of document.querySelectorAll('dialog.entry-editor')) {
  const form = dialog.querySelector('[data-dialog-form]');
  if (!form) continue;
  dialog.addEventListener('cancel', event => {
    if (form.getAttribute('aria-busy') === 'true') event.preventDefault();
  });
  const rotate = form.querySelector('[data-rotate-uuid]');
  const caption = rotate?.textContent;
  const filenames = [...form.querySelectorAll('[data-file-name]')].map(el => [el, el.textContent]);
  dialog.addEventListener('close', () => {
    form.reset();
    if (rotate) {
      form.elements['rotate-uuid'].value = '0';
      rotate.textContent = caption;
    }
    form.querySelectorAll('[data-tls-source]').forEach(updateCertFields);
    for (const [el, text] of filenames) el.textContent = text;
    for (const error of form.querySelectorAll('[role=alert]')) {
      error.textContent = '';
      error.hidden = true;
    }
  });
}

const confirmation = document.getElementById('action-confirm');
let pendingAction;
let confirmedAction;
confirmation?.querySelector('[data-confirm-action]').addEventListener('click', () => {
  const button = pendingAction;
  if (!button?.form) return;
  pendingAction = undefined;
  confirmation.close();
  confirmedAction = button;
  try {
    button.form.requestSubmit(button);
  } finally {
    confirmedAction = undefined;
  }
});
confirmation?.addEventListener('close', () => {
  if (confirmation.open) return;
  pendingAction?.focus();
  pendingAction = undefined;
});

document.addEventListener('submit', async event => {
  const button = event.submitter;
  if (!button) return;
  if (button.dataset.confirm && button !== confirmedAction) {
    event.preventDefault();
    if (!confirmation || confirmation.open) return;
    pendingAction = button;
    confirmation.querySelector('#action-confirm-title').textContent = button.dataset.confirmTitle;
    confirmation.querySelector('#action-confirm-note').textContent = button.dataset.confirm;
    confirmation.querySelector('[data-confirm-action]').textContent =
      button.dataset.confirmLabel || button.textContent.trim();
    confirmation.querySelector('[data-confirm-action]').classList.toggle('danger', button.value !== 'setup');
    confirmation.showModal();
    return;
  }
  if (button.hasAttribute('data-start')) {
    event.target.querySelector('.pending')?.removeAttribute('hidden');
    button.setAttribute('aria-busy', 'true');
  }
  const form = event.target;
  if (!form.hasAttribute('data-dialog-form')) return;
  event.preventDefault();
  const error = form.querySelector('[role=alert]:not([data-source-error])');
  if (form.getAttribute('aria-busy') === 'true') return;
  form.setAttribute('aria-busy','true');
  const data = new FormData(form);
  data.append(button.name, button.value);
  const body = form.enctype === 'multipart/form-data' ? data : new URLSearchParams(data);
  button.disabled = true;
  error.hidden = true;
  error.textContent = '';
  try {
    // The submit button is named action, so form.action can resolve to a DOM element.
    const url = form.getAttribute('action') || window.location.href;
    const result = await fetch(url, { method: 'POST', body, signal: AbortSignal.timeout?.(60000) });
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
    form.removeAttribute('aria-busy');
    button.disabled = false;
    if (error.textContent) error.hidden = false;
  }
});

// Refresh only the readiness section. Keep drafts, focus and scroll position.
async function refreshSetup() {
  const current = document.querySelector('[data-runtime]');
  if (!current?.querySelector('[data-preparing]')) return;
  try {
    const response = await fetch(location.href, { cache: 'no-store' });
    const next = new DOMParser().parseFromString(await response.text(), 'text/html').querySelector('[data-runtime]');
    if (!next) throw new Error();
    if (!next.querySelector('[data-preparing]')) {
      current.replaceWith(next);
      syncSetup();
      document.querySelector('[data-copy-feedback]').textContent = next.querySelector('[role=alert], .runtime-ok')?.textContent || '';
      return;
    }
  } catch {
    current.querySelector('[data-preparing]').textContent = tr('Cannot refresh. Retrying…', '刷新失败，正在重试…');
  }
  setTimeout(refreshSetup, 3000);
}
if (document.querySelector('[data-preparing]')) setTimeout(refreshSetup, 2000);

function syncSetup() {
  const options = document.querySelector('.runtime-choice');
  if (options) options.querySelector('button').disabled = !options.querySelector('input:checked');
}
document.addEventListener('change', event => { if (event.target.name === 'component') syncSetup(); });
syncSetup();
