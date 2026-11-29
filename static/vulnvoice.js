document.querySelectorAll("form[data-pending]").forEach((form) => {
  const button = form.querySelector('button[type="submit"]');
  const status = form.querySelector(".pending-status");
  const idleContent = [...button.childNodes];

  form.addEventListener("submit", (event) => {
    if (button.disabled) {
      event.preventDefault();
      return;
    }
    button.disabled = true;
    button.textContent = form.dataset.pending;
    status.textContent = form.dataset.pending;
  });

  window.addEventListener("pageshow", () => {
    button.disabled = false;
    button.replaceChildren(...idleContent);
    status.textContent = "";
  });
});
