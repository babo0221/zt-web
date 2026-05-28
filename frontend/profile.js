async function loadProfile() {
  try {
    const res = await fetch("/api/me", {
      method: "GET",
      credentials: "include"
    });

    if (!res.ok) {
      window.location.href = "/login.html";
      return;
    }

    const data = await res.json();

    document.getElementById("profileUsername").textContent = data.user?.username || "-";
    document.getElementById("profileRole").textContent = data.user?.role || "-";
    document.getElementById("profileCreatedAt").textContent = data.user?.created_at || "-";
    document.getElementById("profileOverviewTitle").textContent = data.access_overview?.title || "-";
    document.getElementById("profileOverviewDescription").textContent = data.access_overview?.description || "-";
  } catch (err) {
    console.error(err);
    window.location.href = "/login.html";
  }
}

async function changePassword(e) {
  e.preventDefault();

  const current_password = document.getElementById("currentPassword").value.trim();
  const new_password = document.getElementById("newPassword").value.trim();
  const confirm_password = document.getElementById("confirmPassword").value.trim();
  const passwordMsg = document.getElementById("passwordMsg");

  passwordMsg.textContent = "변경 중...";

  try {
    const res = await fetch("/api/change-password", {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      credentials: "include",
      body: JSON.stringify({
        current_password,
        new_password,
        confirm_password
      })
    });

    const data = await res.json();

    if (res.ok) {
      passwordMsg.textContent = data.message || "비밀번호가 변경되었습니다.";
      document.getElementById("changePasswordForm").reset();
    } else {
      passwordMsg.textContent = data.message || "비밀번호 변경 실패";
    }
  } catch (err) {
    console.error(err);
    passwordMsg.textContent = "비밀번호 변경 중 오류가 발생했습니다.";
  }
}

async function logout() {
  try {
    const res = await fetch("/api/logout", {
      method: "POST",
      credentials: "include"
    });

    if (res.ok) {
      window.location.href = "/login.html";
    } else {
      alert("로그아웃 실패");
    }
  } catch (err) {
    console.error(err);
    alert("로그아웃 중 오류가 발생했습니다.");
  }
}

document.addEventListener("DOMContentLoaded", () => {
  loadProfile();

  const logoutBtn = document.getElementById("profileLogoutBtn");
  if (logoutBtn) {
    logoutBtn.addEventListener("click", logout);
  }

  const changePasswordForm = document.getElementById("changePasswordForm");
  if (changePasswordForm) {
    changePasswordForm.addEventListener("submit", changePassword);
  }
});