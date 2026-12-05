const methods = document.querySelectorAll("button[data-kind]");
const forms = document.querySelectorAll(".intake form");
const message = document.getElementById("message");

for (const button of methods) {
  button.addEventListener("click", () => {
    for (const choice of methods)
      choice.setAttribute("aria-pressed", String(choice === button));
    for (const form of forms) form.hidden = form.id !== button.dataset.kind;
    message.textContent = "";
  });
}

for (const form of forms) {
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const controls = document.querySelectorAll(".intake button");
    for (const control of controls) control.disabled = true;
    message.textContent = "원본을 확인하고 프로필을 작성하고 있습니다…";
    try {
      let url = "/api/runs/" + form.id;
      let options;
      if (form.id === "github") {
        options = {
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            repository: document.getElementById("repo").value,
            ref: document.getElementById("ref").value,
          }),
        };
      } else {
        const file = form.querySelector("input[type=file]").files[0];
        url += "?" + new URLSearchParams({ filename: file.name });
        options = {
          headers: {
            "Content-Type":
              form.id === "zip"
                ? "application/zip"
                : "application/octet-stream",
          },
          body: file,
        };
      }
      const response = await fetch(url, { method: "POST", ...options });
      const result = await response.json();
      if (result.run_id) {
        window.location.assign("/runs/" + result.run_id);
        return;
      }
      message.textContent =
        typeof result.detail === "string"
          ? result.detail
          : "입력값을 확인해 주세요.";
    } catch {
      message.textContent =
        "응답을 받지 못했습니다. 작업 목록과 서버 연결을 확인해 주세요.";
    } finally {
      for (const control of controls) control.disabled = false;
    }
  });
}
