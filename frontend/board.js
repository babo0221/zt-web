document.addEventListener("DOMContentLoaded", () => {
    let currentRole = "guest";

    // 1. 유저 정보 및 권한 확인
    fetch("/api/me").then(res => res.json()).then(data => {
        if (data.user) {
            currentRole = data.user.role;
            // 관리자면 공지사항 체크박스 표시
            if (currentRole === 'admin') {
                document.getElementById("noticeOption").style.display = "block";
            }
            loadPosts();
        } else {
            window.location.href = "login.html";
        }
    });

    // 2. 게시글 목록 로드
    function loadPosts() {
        fetch("/api/board/posts").then(res => res.json()).then(data => {
            const listBody = document.getElementById("boardList");
            listBody.innerHTML = "";
            
            data.posts.forEach(post => {
                const row = document.createElement("tr");
                row.style.cursor = "pointer";
                if (post.is_notice) row.style.backgroundColor = "#fff5f8"; // 공지사항 배경 강조
                
                row.onclick = () => openPost(post.id);
                row.innerHTML = `
                    <td style="font-weight:bold; color:${post.is_notice ? '#d780a0' : '#666'}">
                        ${post.is_notice ? 'NOTICE' : 'Post'}
                    </td>
                    <td style="${post.is_notice ? 'font-weight:bold' : ''}">${post.title}</td>
                    <td>${post.author}</td>
                    <td>${post.created_at}</td>
                `;
                listBody.appendChild(row);
            });
        });
    }

    // 3. 상세 내용 조회 (모달)
    function openPost(postId) {
        fetch(`/api/board/post/${postId}`).then(res => res.json()).then(post => {
            document.getElementById("viewTitle").innerText = post.title;
            document.getElementById("viewAuthor").innerText = post.author;
            document.getElementById("viewDate").innerText = post.created_at;
            document.getElementById("viewContent").innerText = post.content;
            document.getElementById("viewType").innerText = post.is_notice ? "NOTICE" : "POST";
            
            // 관리자면 삭제 버튼 표시
            const delBtn = document.getElementById("deletePostBtn");
            if (currentRole === 'admin') {
                delBtn.style.display = "inline-block";
                delBtn.onclick = () => deletePost(postId);
            } else {
                delBtn.style.display = "none";
            }
            
            document.getElementById("viewPostModal").style.display = "block";
            document.getElementById("modalOverlay").style.display = "block";
        });
    }

    // 4. 게시글 삭제
    function deletePost(postId) {
        if (confirm("이 게시글을 삭제하시겠습니까?")) {
            fetch(`/api/board/post/${postId}`, { method: 'DELETE' })
                .then(res => res.json())
                .then(data => {
                    alert("삭제되었습니다.");
                    location.reload();
                });
        }
    }

    // 5. 버튼 이벤트 리스너
    document.getElementById("writePostBtn").onclick = () => {
        document.getElementById("writeFormSection").style.display = "block";
    };

    document.getElementById("cancelWrite").onclick = () => {
        document.getElementById("writeFormSection").style.display = "none";
    };

    document.getElementById("closeView").onclick = () => {
        document.getElementById("viewPostModal").style.display = "none";
        document.getElementById("modalOverlay").style.display = "none";
    };

    // 6. 게시글 저장 (Publish)
    document.getElementById("submitPost").onclick = () => {
        const title = document.getElementById("postTitle").value;
        const content = document.getElementById("postContent").value;
        const isNotice = document.getElementById("isNotice").checked;

        if (!title || !content) {
            alert("제목과 내용을 모두 입력해주세요.");
            return;
        }

        fetch("/api/board/post", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ title, content, is_notice: isNotice })
        }).then(res => {
            if (res.ok) location.reload();
            else alert("저장 실패");
        });
    };
});