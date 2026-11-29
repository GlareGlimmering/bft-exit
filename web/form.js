'use strict';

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
    rotate.textContent = requested.value === '1' ? '取消轮换' : '随机轮换';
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

document.querySelector('[data-copy-key]')?.addEventListener('click', async () => {
  const key = document.getElementById('wg-public-key');
  const status = document.querySelector('[data-copy-status]');
  try {
    if (navigator.clipboard) {
      await navigator.clipboard.writeText(key.value);
    } else {
      key.focus();
      key.select();
      if (!document.execCommand('copy')) throw new Error();
    }
    status.textContent = '已复制';
  } catch (_) {
    key.focus();
    key.select();
    status.textContent = '公钥已选中，请手动复制。';
  }
  status.hidden = false;
});

const ipCopy = document.querySelector('[data-copy-ip]');
let copyTimeout;
ipCopy?.addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(ipCopy.dataset.copyIp);
    const feedback = document.querySelector('[data-ip-feedback]');
    clearTimeout(copyTimeout);
    ipCopy.setAttribute('data-copied', '');
    feedback.textContent = '已复制公网 IPv4';
    copyTimeout = setTimeout(() => {
      ipCopy.removeAttribute('data-copied');
      feedback.textContent = '';
    }, 1600);
  } catch (_) {
    window.prompt('请复制公网 IPv4', ipCopy.dataset.copyIp);
  }
});

for (const zone of document.querySelectorAll('.file-drop')) {
  const input = zone.querySelector('input');
  const name = zone.querySelector('[data-file-name]');
  input.addEventListener('change', () => {
    name.textContent = input.files[0]?.name || '或拖入一个文件';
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
      name.textContent = '每个区域请选择一个文件';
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
        ? '请求校验失败，请刷新页面后重试（HTTP ' + result.status + '）。'
        : '保存失败（HTTP ' + result.status + '）。');
  } catch (_) {
    error.textContent = '无法连接面板，请重试。';
  } finally {
    button.disabled = false;
    if (error.textContent) error.hidden = false;
  }
});
