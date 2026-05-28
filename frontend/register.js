document.addEventListener("DOMContentLoaded", function () {
    const form = document.getElementById("registerForm");
    const msg = document.getElementById("registerMsg");

    if (!form || !msg) return;

    form.addEventListener("submit", async function (e) {
        e.preventDefault();

        const username = document.getElementById("username").value.trim();
        const password = document.getElementById("password").value;

        msg.innerText = "";
        msg.style.color = "";

        if (!username || !password) {
            msg.innerText = "Please fill in all fields.";
            msg.style.color = "red";
            return;
        }

        try {
            const response = await fetch("/api/register", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                credentials: "include",
                body: JSON.stringify({ username, password })
            });

            const data = await response.json();

            if (response.ok) {
                msg.innerText = "Registration successful! Redirecting...";
                msg.style.color = "green";
                setTimeout(() => {
                    window.location.href = "/login.html";
                }, 1000);
            } else {
                msg.innerText = data.message || "Registration failed.";
                msg.style.color = "red";
            }
        } catch (error) {
            console.error("Registration request error:", error);
            msg.innerText = "A server error occurred.";
            msg.style.color = "red";
        }
    });
});
