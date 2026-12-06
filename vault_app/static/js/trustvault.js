/* TrustVault Lightweight UI Enhancements (No Backend Mutation) */
(function () {
    "use strict";

    // Mobile sidebar drawer toggle
    const sidebar = document.getElementById("tvSidebar");
    const backdrop = document.getElementById("tvSidebarBackdrop");
    const toggleBtn = document.getElementById("tvSidebarToggle");

    function closeSidebar() {
        if (sidebar) sidebar.classList.remove("open");
        if (backdrop) backdrop.classList.remove("show");
    }

    if (toggleBtn && sidebar && backdrop) {
        toggleBtn.addEventListener("click", function () {
            sidebar.classList.toggle("open");
            backdrop.classList.toggle("show");
        });
        backdrop.addEventListener("click", closeSidebar);
    }

    // Top search bar: filters visible document rows/items by data-search-text
    const searchInput = document.getElementById("tvGlobalDocSearch");
    if (searchInput) {
        searchInput.addEventListener("input", function () {
            const term = searchInput.value.trim().toLowerCase();
            const searchableItems = document.querySelectorAll("[data-tv-searchable]");
            if (searchableItems.length === 0) return;

            searchableItems.forEach(function (el) {
                const hay = (el.getAttribute("data-tv-searchable") || el.textContent || "").toLowerCase();
                el.style.display = !term || hay.includes(term) ? "" : "none";
            });
        });

        searchInput.addEventListener("keydown", function (event) {
            if (event.key === "Enter") {
                const searchableItems = document.querySelectorAll("[data-tv-searchable]");
                if (searchableItems.length === 0) {
                    event.preventDefault();
                    window.location.href = "/documents/mine";
                }
            }
        });
    }

    // Add loading spinner feedback on form submit without altering form field names or CSRF
    document.querySelectorAll("form[data-tv-loading]").forEach(function (form) {
        form.addEventListener("submit", function () {
            const btn = form.querySelector('button[type="submit"], input[type="submit"]');
            if (btn && !btn.disabled) {
                setTimeout(function () {
                    btn.disabled = true;
                    if (btn.tagName === "INPUT") {
                        btn.value = "Processing...";
                    } else {
                        btn.innerHTML = '<span class="spinner-border spinner-border-sm me-2" role="status" aria-hidden="true"></span>Processing...';
                    }
                }, 0);
            }
        });
    });
})();
