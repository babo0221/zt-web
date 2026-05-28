function renderUsers(users) {
  const wrap = document.getElementById("adminUsersTableWrap");

  if (!users.length) {
    wrap.innerHTML = "<p>조회된 사용자가 없습니다.</p>";
    return;
  }

  let html = `
    <div class="table-wrap">
      <table class="admin-table">
        <thead>
          <tr>
            <th>ID</th>
            <th>Username</th>
            <th>Role</th>
            <th>Created At</th>
          </tr>
        </thead>
        <tbody>
  `;

  users.forEach((user) => {
    html += `
      <tr>
        <td>${user.id}</td>
        <td>${user.username}</td>
        <td>${user.role}</td>
        <td>${user.created_at || ""}</td>
      </tr>
    `;
  });

  html += `
        </tbody>
      </table>
    </div>
  `;

  wrap.innerHTML = html;
}

async function loadAdminUsers() {
  try {
    const res = await fetch("/api/admin/users", {
      method: "GET",
      credentials: "include"
    });

    if (res.status === 403) {
      alert("관리자만 접근할 수 있습니다.");
      window.location.href = "/dashboard.html";
      return;
    }

    if (!res.ok) {
      alert("사용자 목록을 불러오지 못했습니다.");
      return;
    }

    const data = await res.json();
    renderUsers(data.users || []);
  } catch (err) {
    console.error(err);
    window.location.href = "/login.html";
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
  loadAdminUsers();

  const logoutBtn = document.getElementById("adminLogoutBtn");
  if (logoutBtn) {
    logoutBtn.addEventListener("click", logout);
  }
});