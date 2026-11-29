'use strict';

document.addEventListener('submit', event => {
  const button = event.submitter;
  if (!button) return;
  if (button.dataset.confirm && !window.confirm(button.dataset.confirm)) {
    event.preventDefault();
    return;
  }
  if (button.hasAttribute('data-start')) {
    event.currentTarget.querySelector('.pending')?.removeAttribute('hidden');
    button.setAttribute('aria-busy', 'true');
  }
});
