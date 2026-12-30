"use strict";

document.querySelectorAll(".status-form").forEach((form) => {
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const select = form.querySelector("select[name='status']");
    const token = form.querySelector("input[name='csrf_token']").value;
    const feedback = form.querySelector(".status-feedback");
    const button = form.querySelector("button[type='submit']");

    feedback.textContent = "Saving…";
    button.disabled = true;
    try {
      const response = await fetch(form.dataset.statusUrl, {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": token,
        },
        body: JSON.stringify({ status: select.value }),
      });
      const result = await response.json();
      if (!response.ok) {
        throw new Error(result.error?.message || "The status could not be updated.");
      }
      feedback.textContent = "Status saved.";
      window.location.reload();
    } catch (error) {
      feedback.textContent = error.message;
      button.disabled = false;
    }
  });
});
