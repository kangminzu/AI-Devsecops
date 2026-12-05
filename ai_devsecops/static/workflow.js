const panel = document.getElementById("workflow");
document
  .getElementById("delete-run")
  ?.addEventListener("click", async (event) => {
    if (
      !window.confirm(
        "이 작업과 편집 권한을 삭제할까요? 공유 링크도 사용할 수 없게 됩니다.",
      )
    )
      return;
    const button = event.currentTarget;
    button.disabled = true;
    try {
      const response = await fetch("/api/runs/" + button.dataset.run, {
        method: "DELETE",
      });
      if (!response.ok) throw Error((await response.json()).detail);
      window.location.assign("/");
    } catch (error) {
      document.getElementById("delete-message").textContent = error.message;
      button.disabled = false;
    }
  });
if (panel)
  panel.addEventListener("click", async (event) => {
    const button = event.target.closest(
      "button[data-action], button[data-job-action]",
    );
    if (!button) return;
    const controls = panel.querySelectorAll("button");
    const output = document.getElementById("action-message");
    for (const item of controls) item.disabled = true;
    output.textContent = "작업을 진행하고 있습니다…";
    try {
      const action = button.dataset.action;
      const body = { action };
      if (action === "contract")
        body.contract = JSON.parse(
          document.getElementById("contract-json").value,
        );
      if (action === "repair")
        body.source_patch = JSON.parse(
          document.getElementById("source-patch-json").value,
        );
      if (action === "plan")
        body.candidate_id = document.getElementById("candidate-id").value;
      if (action === "approve") body.approval_hash = button.dataset.hash;
      const endpoint = button.dataset.jobAction
        ? "/jobs/" + button.dataset.job + "/" + button.dataset.jobAction
        : "/actions";
      const response = await fetch(
        "/api/runs/" + panel.dataset.run + endpoint,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: button.dataset.jobAction ? undefined : JSON.stringify(body),
        },
      );
      const result = await response.json();
      if (!response.ok)
        throw Error(
          typeof result.detail === "string"
            ? result.detail
            : JSON.stringify(result.detail),
        );
      window.location.reload();
    } catch (error) {
      output.textContent = error.message;
      for (const item of controls) item.disabled = false;
    }
  });
const jobState = document.getElementById("job-state");
if (panel && jobState?.dataset.active === "true") {
  for (const button of panel.querySelectorAll("button[data-action]"))
    button.disabled = true;
  const poll = async () => {
    try {
      const response = await fetch("/api/runs/" + panel.dataset.run);
      if (
        response.ok &&
        (await response.json()).job?.state !== jobState.dataset.state
      ) {
        window.location.reload();
        return;
      }
    } catch {
      /* Retry a transient network failure without losing the run. */
    }
    setTimeout(poll, 2000);
  };
  setTimeout(poll, 2000);
}
