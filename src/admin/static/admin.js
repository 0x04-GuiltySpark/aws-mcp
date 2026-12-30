// Conveniences only: every action also works without this script.
'use strict';

for (const button of document.querySelectorAll('.reveal')) {
  const input = document.getElementById(button.getAttribute('aria-controls'));
  button.hidden = false;
  button.addEventListener('click', () => {
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    button.textContent = show ? 'Hide' : 'Show';
    input.focus();
  });
}

for (const button of document.querySelectorAll('.copy')) {
  // The clipboard is only available over HTTPS or on localhost.
  if (!navigator.clipboard) continue;
  const label = button.querySelector('span');
  button.hidden = false;
  button.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(button.closest('.snippet').querySelector('code').textContent);
      label.textContent = 'Copied';
    } catch {
      label.textContent = 'Copy failed';
    }
    setTimeout(() => (label.textContent = 'Copy'), 2000);
  });
}

for (const zone of document.querySelectorAll('.dropzone')) {
  const input = zone.querySelector('input[type=file]');
  const output = zone.querySelector('output');
  const show = () => {
    const file = input.files[0];
    zone.classList.toggle('filled', Boolean(file));
    output.textContent = file ? 'Ready to upload' : output.dataset.empty;
  };
  for (const type of ['dragenter', 'dragover']) {
    zone.addEventListener(type, (event) => {
      event.preventDefault();
      zone.classList.add('over');
    });
  }
  for (const type of ['dragleave', 'drop']) {
    zone.addEventListener(type, () => zone.classList.remove('over'));
  }
  zone.addEventListener('drop', (event) => {
    event.preventDefault();
    if (event.dataTransfer.files.length) {
      input.files = event.dataTransfer.files;
      show();
    }
  });
  input.addEventListener('change', show);
}

let changed = false;
for (const form of document.querySelectorAll('form')) {
  if (form.dataset.guard !== undefined) {
    form.addEventListener('input', () => (changed = true));
  }
  form.addEventListener('submit', (event) => {
    if (form.dataset.sent) {
      event.preventDefault();
      return;
    }
    form.dataset.sent = 'true';
    changed = false;
    // Keep the button enabled so the browser still submits its name and value.
    const button = event.submitter;
    if (button?.dataset.busy) {
      button.dataset.label = button.innerHTML;
      button.textContent = button.dataset.busy;
      button.setAttribute('aria-disabled', 'true');
    }
  });
}

addEventListener('beforeunload', (event) => {
  if (changed) event.preventDefault();
});

// Restore buttons when the browser returns to a cached page.
addEventListener('pageshow', (event) => {
  if (event.persisted) location.reload();
});

document.querySelector('[aria-invalid=true]')?.focus();
