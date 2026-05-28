function getRoleTitle(role) {
  if (role === "admin") return "Admin Access";
  if (role === "manager") return "Manager Access";
  if (role === "user") return "User Access";
  return "Guest Access";
}

function renderDocs(docs) {
  const docsGrid = document.getElementById("docsGrid");
  docsGrid.innerHTML = "";

  if (!docs.length) {
    docsGrid.innerHTML = `<p>열람 가능한 문서가 없습니다.</p>`;
    return;
  }

  docs.forEach((doc) => {
    const card = document.createElement("div");
    card.className = "feature-card";

    card.innerHTML = `
      <span class="feature-label">${doc.required_role.toUpperCase()}</span>
      <h3>${doc.title}</h3>
      <p>${doc.description || ""}</p>
      <p class="doc-role-text">Required role: ${doc.required_role}</p>
      <button class="primary-btn doc-download-btn" data-doc-id="${doc.id}">
        Download
      </button>
    `;

    docsGrid.appendChild(card);
  });

  document.querySelectorAll(".doc-download-btn").forEach((button) => {
    button.addEventListener("click", () => {
      const docId = button.getAttribute("data-doc-id");
      window.location.href = `/api/docs/${docId}/download`;
    });
  });
}

async function loadDocsPage() {
  try {
    const meRes = await fetch("/api/me", {
      method: "GET",
      credentials: "include"
    });

    if (!meRes.ok) {
      window.location.href = "/login.html";
      return;
    }

    const meData = await meRes.json();

    document.getElementById("docsRoleTitle").textContent =
      getRoleTitle(meData.user.role);

    document.getElementById("docsSessionText").textContent =
      `User: ${meData.user.username} / Role: ${meData.user.role}`;

    if (meData.user.role === "admin") {
      const adminBtn = document.getElementById("adminPageBtn");
      if (adminBtn) {
        adminBtn.style.display = "inline-block";
      }
    }

    const docsRes = await fetch("/api/docs", {
      method: "GET",
      credentials: "include"
    });

    if (!docsRes.ok) {
      const errorText = await docsRes.text();
      console.error("docs api error:", errorText);
      alert("문서 목록을 불러오지 못했습니다.");
      return;
    }

    const docsData = await docsRes.json();
    renderDocs(docsData.docs || []);
  } catch (err) {
    console.error("docs load error:", err);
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
  loadDocsPage();

  const logoutBtn = document.getElementById("docsLogoutBtn");
  if (logoutBtn) {
    logoutBtn.addEventListener("click", logout);
  }
});