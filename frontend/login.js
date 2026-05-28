document.addEventListener("DOMContentLoaded", () => {
  const loginForm = document.getElementById("loginForm");
  const loginMsg = document.getElementById("loginMsg");

  console.log("login.js loaded");
  console.log("loginForm:", loginForm);

  if (!loginForm) {
    console.error("loginForm not found");
    return;
  }

  loginForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    console.log("submit intercepted");

    const username = document.getElementById("username")?.value.trim();
    const password = document.getElementById("password")?.value.trim();

    if (!username || !password) {
      loginMsg.textContent = "아이디와 비밀번호를 입력하세요.";
      return;
    }

    loginMsg.textContent = "로그인 중...";

    try {
      const res = await fetch("/api/login", {
        method: "POST",
        headers: {
          "Content-Type": "application/json"
        },
        credentials: "include",
        body: JSON.stringify({ username, password })
      });

      const data = await res.json();
      console.log("login response:", data);

      if (res.ok) {
        loginMsg.textContent = data.message || "로그인 성공";
        window.location.href = "/dashboard.html";
      } else {
        loginMsg.textContent = data.message || "로그인 실패";
      }
    } catch (err) {
      console.error("login error:", err);
      loginMsg.textContent = "서버 요청 중 오류가 발생했습니다.";
    }
  });
});