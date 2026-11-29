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
  try {
    const result = await fetch(form.action, { method: 'POST', body });
    if (result.redirected) {
      window.location.assign(result.url);
      return;
    }
    const page = new DOMParser().parseFromString(await result.text(), 'text/html');
    error.textContent = page.querySelector('main > [role=alert]')?.textContent ||
      '保存失败，请检查登录状态后重试。';
  } catch (_) {
    error.textContent = '无法连接面板，请重试。';
  } finally {
    button.disabled = false;
    if (error.textContent) error.hidden = false;
  }
});
