/**
 * Glycon C2 - Tactical UI Engine (100% Local Vanilla ES6+, Zero CDN)
 * Provides Modals, Promise-based Confirm/Prompt Dialogs, Toasts, Tabs, and Image Lightbox.
 */
(function () {
    'use strict';

    function escapeHtml(unsafe) {
        if (unsafe === null || unsafe === undefined) return '';
        return String(unsafe)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#039;');
    }

    // SVG Icons for JS components
    const ICONS = {
        success: '<svg class="w-5 h-5 text-emerald-400 shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M9 12.75L11.25 15 15 9.75M21 12a9 9 0 11-18 0 9 9 0 0118 0z"/></svg>',
        danger: '<svg class="w-5 h-5 text-rose-400 shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M12 9v3.75m9-.75a9 9 0 11-18 0 9 9 0 0118 0zm-9 3.75h.008v.008H12v-.008z"/></svg>',
        warning: '<svg class="w-5 h-5 text-amber-400 shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M12 9v3.75m-9.303 3.376c-.866 1.5.217 3.374 1.948 3.374h14.71c1.73 0 2.813-1.874 1.948-3.374L13.949 3.378c-.866-1.5-3.032-1.5-3.898 0L2.697 16.126zM12 15.75h.007v.008H12v-.008z"/></svg>',
        info: '<svg class="w-5 h-5 text-cyan-400 shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M11.25 11.25l.041-.02a.75.75 0 011.063.852l-.708 2.836a.75.75 0 001.063.853l.041-.021M21 12a9 9 0 11-18 0 9 9 0 0118 0zm-9-3.75h.008v.008H12V8.25z"/></svg>',
        close: '<svg class="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12"/></svg>'
    };

    // -------------------------------------------------------------------------
    // 1. Toast Notification System
    // -------------------------------------------------------------------------
    function ensureToastContainer() {
        let container = document.getElementById('glycon-toast-container');
        if (!container) {
            container = document.createElement('div');
            container.id = 'glycon-toast-container';
            container.className = 'fixed bottom-5 right-5 z-[100] flex flex-col gap-2.5 max-w-sm w-full pointer-events-none';
            document.body.appendChild(container);
        }
        return container;
    }

    function toast(title, message = '', type = 'info', duration = 4500) {
        // Normalize arguments if called as toast(message, type)
        if (!message && ['success', 'danger', 'error', 'warning', 'info'].includes(type)) {
            message = title;
            title = type === 'danger' || type === 'error' ? 'Error' : type.charAt(0).toUpperCase() + type.slice(1);
        }

        const normType = (type === 'error' || type === 'danger') ? 'danger'
            : (type === 'success') ? 'success'
            : (type === 'warning') ? 'warning'
            : 'info';

        const borderColors = {
            success: 'border-emerald-500/50 bg-slate-900/95 shadow-emerald-950/30',
            danger: 'border-rose-500/50 bg-slate-900/95 shadow-rose-950/30',
            warning: 'border-amber-500/50 bg-slate-900/95 shadow-amber-950/30',
            info: 'border-cyan-500/50 bg-slate-900/95 shadow-cyan-950/30'
        };

        const container = ensureToastContainer();
        const el = document.createElement('div');
        el.className = `pointer-events-auto flex items-start gap-3 p-4 rounded-xl border ${borderColors[normType]} backdrop-blur-md shadow-xl text-slate-100 transition-all duration-200 opacity-0 translate-y-2`;
        el.setAttribute('role', 'alert');

        el.innerHTML = `
            ${ICONS[normType]}
            <div class="flex-1 min-w-0">
                <p class="text-xs font-semibold uppercase tracking-wider text-slate-200">${escapeHtml(title)}</p>
                ${message ? `<p class="text-sm text-slate-300 mt-0.5 break-words">${escapeHtml(message)}</p>` : ''}
            </div>
            <button type="button" class="text-slate-400 hover:text-slate-100 p-1 rounded-lg hover:bg-slate-800/80 transition-colors" aria-label="Close">
                ${ICONS.close}
            </button>
        `;

        const closeBtn = el.querySelector('button');
        const removeToast = () => {
            el.classList.add('opacity-0', 'translate-y-2');
            setTimeout(() => el.remove(), 200);
        };
        closeBtn.addEventListener('click', removeToast);

        container.appendChild(el);
        requestAnimationFrame(() => {
            el.classList.remove('opacity-0', 'translate-y-2');
        });

        if (duration > 0) {
            setTimeout(removeToast, duration);
        }
    }

    // -------------------------------------------------------------------------
    // 2. Modal System
    // -------------------------------------------------------------------------
    function resolveModal(modalIdOrEl) {
        if (!modalIdOrEl) return null;
        if (typeof modalIdOrEl === 'string') {
            const cleanId = modalIdOrEl.startsWith('#') ? modalIdOrEl.slice(1) : modalIdOrEl;
            return document.getElementById(cleanId);
        }
        return modalIdOrEl;
    }

    function openModal(modalIdOrEl, triggerEl = null) {
        const modal = resolveModal(modalIdOrEl);
        if (!modal) return;

        modal.classList.remove('hidden');
        modal.classList.add('flex');
        modal.setAttribute('aria-hidden', 'false');

        // Dispatch custom events for dynamic modal listeners (e.g. shellcode outputs & system info)
        const showEvent = new CustomEvent('glycon:modal-show', {
            bubbles: true,
            detail: { relatedTarget: triggerEl }
        });
        showEvent.relatedTarget = triggerEl;
        modal.dispatchEvent(showEvent);

        const bsCompatEvent = new CustomEvent('show.bs.modal', { bubbles: true });
        bsCompatEvent.relatedTarget = triggerEl;
        modal.dispatchEvent(bsCompatEvent);

        // Focus first input if present
        setTimeout(() => {
            const firstInput = modal.querySelector('input:not([type="hidden"]):not([readonly]), select, textarea');
            if (firstInput) firstInput.focus();
        }, 50);
    }

    function closeModal(modalIdOrEl) {
        const modal = resolveModal(modalIdOrEl);
        if (!modal) return;

        modal.classList.add('hidden');
        modal.classList.remove('flex');
        modal.setAttribute('aria-hidden', 'true');

        const hideEvent = new CustomEvent('hidden.bs.modal', { bubbles: true });
        modal.dispatchEvent(hideEvent);
    }

    // -------------------------------------------------------------------------
    // 3. Promise-based Confirm & Prompt Dialogs (Replaces native confirm/prompt)
    // -------------------------------------------------------------------------
    let activeDialogResolver = null;

    function ensureDialogModal() {
        let modal = document.getElementById('glycon-dialog-modal');
        if (modal) return modal;

        modal = document.createElement('div');
        modal.id = 'glycon-dialog-modal';
        modal.className = 'fixed inset-0 z-[95] hidden items-center justify-center p-4 bg-slate-950/80 backdrop-blur-sm';
        modal.innerHTML = `
            <div class="bg-slate-900 border border-slate-800 rounded-xl shadow-2xl max-w-md w-full overflow-hidden animate-in fade-in zoom-in-95 duration-150">
                <div class="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
                    <h3 id="glycon-dialog-title" class="text-base font-semibold text-slate-100">Confirm Action</h3>
                    <button type="button" id="glycon-dialog-x" class="text-slate-400 hover:text-slate-200 p-1 rounded-lg hover:bg-slate-800">
                        ${ICONS.close}
                    </button>
                </div>
                <form id="glycon-dialog-form">
                    <div class="p-5 space-y-4">
                        <p id="glycon-dialog-message" class="text-sm text-slate-300 whitespace-pre-line leading-relaxed"></p>
                        <div id="glycon-dialog-input-wrap" class="hidden space-y-1.5">
                            <label id="glycon-dialog-label" for="glycon-dialog-input" class="block text-xs font-medium uppercase tracking-wider text-slate-400"></label>
                            <input id="glycon-dialog-input" type="text" class="tactical-input font-mono" autocomplete="off">
                        </div>
                    </div>
                    <div class="px-5 py-3.5 bg-slate-950/60 border-t border-slate-800 flex items-center justify-end gap-2.5">
                        <button type="button" id="glycon-dialog-cancel" class="tactical-btn-secondary">Cancel</button>
                        <button type="submit" id="glycon-dialog-confirm" class="tactical-btn-primary">Confirm</button>
                    </div>
                </form>
            </div>
        `;
        document.body.appendChild(modal);
        return modal;
    }

    function confirmDialog(options = {}) {
        if (typeof options === 'string') {
            options = { message: options };
        }
        const {
            title = 'Confirm Operation',
            message = 'Are you sure you want to proceed?',
            confirmText = 'Confirm',
            cancelText = 'Cancel',
            variant = 'danger'
        } = options;

        return new Promise((resolve) => {
            const modal = ensureDialogModal();
            const titleEl = document.getElementById('glycon-dialog-title');
            const msgEl = document.getElementById('glycon-dialog-message');
            const inputWrap = document.getElementById('glycon-dialog-input-wrap');
            const confirmBtn = document.getElementById('glycon-dialog-confirm');
            const cancelBtn = document.getElementById('glycon-dialog-cancel');
            const closeX = document.getElementById('glycon-dialog-x');
            const form = document.getElementById('glycon-dialog-form');

            titleEl.textContent = title;
            msgEl.textContent = message;
            msgEl.classList.toggle('hidden', !message);
            inputWrap.classList.add('hidden');
            confirmBtn.textContent = confirmText;
            cancelBtn.textContent = cancelText;

            confirmBtn.className = variant === 'danger'
                ? 'tactical-btn-danger'
                : variant === 'warning'
                ? 'tactical-btn-warning'
                : 'tactical-btn-primary';

            const cleanup = (result) => {
                modal.classList.add('hidden');
                modal.classList.remove('flex');
                form.onsubmit = null;
                cancelBtn.onclick = null;
                closeX.onclick = null;
                activeDialogResolver = null;
                resolve(result);
            };

            activeDialogResolver = () => cleanup(false);
            form.onsubmit = (e) => {
                e.preventDefault();
                cleanup(true);
            };
            cancelBtn.onclick = () => cleanup(false);
            closeX.onclick = () => cleanup(false);

            modal.classList.remove('hidden');
            modal.classList.add('flex');
            setTimeout(() => confirmBtn.focus(), 30);
        });
    }

    function promptDialog(options = {}) {
        if (typeof options === 'string') {
            options = { title: options };
        }
        const {
            title = 'Input Required',
            message = '',
            label = 'Value',
            placeholder = '',
            defaultValue = '',
            confirmText = 'Execute',
            cancelText = 'Cancel',
            inputType = 'text'
        } = options;

        return new Promise((resolve) => {
            const modal = ensureDialogModal();
            const titleEl = document.getElementById('glycon-dialog-title');
            const msgEl = document.getElementById('glycon-dialog-message');
            const inputWrap = document.getElementById('glycon-dialog-input-wrap');
            const labelEl = document.getElementById('glycon-dialog-label');
            const inputEl = document.getElementById('glycon-dialog-input');
            const confirmBtn = document.getElementById('glycon-dialog-confirm');
            const cancelBtn = document.getElementById('glycon-dialog-cancel');
            const closeX = document.getElementById('glycon-dialog-x');
            const form = document.getElementById('glycon-dialog-form');

            titleEl.textContent = title;
            msgEl.textContent = message;
            msgEl.classList.toggle('hidden', !message);

            inputWrap.classList.remove('hidden');
            labelEl.textContent = label;
            inputEl.type = inputType;
            inputEl.placeholder = placeholder;
            inputEl.value = defaultValue;

            confirmBtn.textContent = confirmText;
            confirmBtn.className = 'tactical-btn-primary';
            cancelBtn.textContent = cancelText;

            const cleanup = (value) => {
                modal.classList.add('hidden');
                modal.classList.remove('flex');
                form.onsubmit = null;
                cancelBtn.onclick = null;
                closeX.onclick = null;
                activeDialogResolver = null;
                resolve(value);
            };

            activeDialogResolver = () => cleanup(null);
            form.onsubmit = (e) => {
                e.preventDefault();
                cleanup(inputEl.value);
            };
            cancelBtn.onclick = () => cleanup(null);
            closeX.onclick = () => cleanup(null);

            modal.classList.remove('hidden');
            modal.classList.add('flex');
            setTimeout(() => {
                inputEl.focus();
                inputEl.select();
            }, 30);
        });
    }

    // -------------------------------------------------------------------------
    // 4. Built-in Image Lightbox (Zero jQuery / Zero CDN)
    // -------------------------------------------------------------------------
    let lightboxItems = [];
    let lightboxIndex = 0;

    function ensureLightbox() {
        let lb = document.getElementById('glycon-lightbox');
        if (lb) return lb;

        lb = document.createElement('div');
        lb.id = 'glycon-lightbox';
        lb.className = 'fixed inset-0 z-[98] hidden items-center justify-center bg-slate-950/90 backdrop-blur-md p-4 select-none';
        lb.innerHTML = `
            <button type="button" id="glycon-lb-close" class="absolute top-4 right-4 z-10 p-2.5 rounded-full bg-slate-900/90 text-slate-300 hover:text-white border border-slate-700/80 hover:bg-slate-800 transition-colors" aria-label="Close preview">
                <svg class="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12"/></svg>
            </button>
            <button type="button" id="glycon-lb-prev" class="absolute left-4 top-1/2 -translate-y-1/2 z-10 p-3 rounded-full bg-slate-900/90 text-slate-300 hover:text-white border border-slate-700/80 hover:bg-slate-800 transition-colors" aria-label="Previous image">
                <svg class="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M15.75 19.5L8.25 12l7.5-7.5"/></svg>
            </button>
            <button type="button" id="glycon-lb-next" class="absolute right-4 top-1/2 -translate-y-1/2 z-10 p-3 rounded-full bg-slate-900/90 text-slate-300 hover:text-white border border-slate-700/80 hover:bg-slate-800 transition-colors" aria-label="Next image">
                <svg class="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M8.25 4.5l7.5 7.5-7.5 7.5"/></svg>
            </button>
            <div class="max-w-6xl max-h-[90vh] flex flex-col items-center gap-3">
                <img id="glycon-lb-img" src="" alt="Preview" class="max-h-[82vh] max-w-full object-contain rounded-xl border border-slate-800 shadow-2xl bg-slate-900">
                <div id="glycon-lb-caption" class="text-xs font-mono text-slate-300 bg-slate-900/90 px-3.5 py-1.5 rounded-full border border-slate-800"></div>
            </div>
        `;
        document.body.appendChild(lb);

        document.getElementById('glycon-lb-close').addEventListener('click', closeLightbox);
        document.getElementById('glycon-lb-prev').addEventListener('click', (e) => {
            e.stopPropagation();
            stepLightbox(-1);
        });
        document.getElementById('glycon-lb-next').addEventListener('click', (e) => {
            e.stopPropagation();
            stepLightbox(1);
        });
        lb.addEventListener('click', (e) => {
            if (e.target === lb) closeLightbox();
        });

        return lb;
    }

    function updateLightboxView() {
        const item = lightboxItems[lightboxIndex];
        if (!item) return;
        const img = document.getElementById('glycon-lb-img');
        const cap = document.getElementById('glycon-lb-caption');
        const prevBtn = document.getElementById('glycon-lb-prev');
        const nextBtn = document.getElementById('glycon-lb-next');

        img.src = item.src;
        const countLabel = lightboxItems.length > 1 ? ` (${lightboxIndex + 1} / ${lightboxItems.length})` : '';
        cap.textContent = (item.caption || 'Capture Preview') + countLabel;

        prevBtn.classList.toggle('hidden', lightboxItems.length <= 1);
        nextBtn.classList.toggle('hidden', lightboxItems.length <= 1);
    }

    function openLightbox(src, caption = '', group = null) {
        const lb = ensureLightbox();
        if (group) {
            const links = Array.from(document.querySelectorAll(`a[data-lightbox="${group}"]`));
            lightboxItems = links.map(a => ({
                src: a.getAttribute('href'),
                caption: a.getAttribute('data-title') || a.closest('.screenshot-card, .webcam-card, div')?.querySelector('p, .caption')?.textContent?.trim() || ''
            }));
            lightboxIndex = Math.max(0, lightboxItems.findIndex(i => i.src === src));
        } else {
            lightboxItems = [{ src, caption }];
            lightboxIndex = 0;
        }
        updateLightboxView();
        lb.classList.remove('hidden');
        lb.classList.add('flex');
    }

    function stepLightbox(delta) {
        if (lightboxItems.length <= 1) return;
        lightboxIndex = (lightboxIndex + delta + lightboxItems.length) % lightboxItems.length;
        updateLightboxView();
    }

    function closeLightbox() {
        const lb = document.getElementById('glycon-lightbox');
        if (lb) {
            lb.classList.add('hidden');
            lb.classList.remove('flex');
        }
    }

    // -------------------------------------------------------------------------
    // 5. Global Event Delegation (Modals, Tabs, Lightbox, Escape key)
    // -------------------------------------------------------------------------
    document.addEventListener('click', function (e) {
        // Lightbox trigger
        const lbLink = e.target.closest('a[data-lightbox]');
        if (lbLink) {
            e.preventDefault();
            openLightbox(
                lbLink.getAttribute('href'),
                lbLink.getAttribute('data-title') || '',
                lbLink.getAttribute('data-lightbox')
            );
            return;
        }

        // Open modal trigger
        const modalTrigger = e.target.closest('[data-modal-target], [data-bs-toggle="modal"]');
        if (modalTrigger) {
            e.preventDefault();
            const targetId = modalTrigger.getAttribute('data-modal-target') || modalTrigger.getAttribute('data-bs-target');
            openModal(targetId, modalTrigger);
            return;
        }

        // Close modal trigger
        const modalClose = e.target.closest('[data-modal-close], [data-bs-dismiss="modal"]');
        if (modalClose) {
            e.preventDefault();
            const parentModal = modalClose.closest('.glycon-modal, .modal');
            if (parentModal) closeModal(parentModal);
            return;
        }

        // Click on modal backdrop
        if (e.target.classList.contains('glycon-modal')) {
            closeModal(e.target);
            return;
        }

        // Tab trigger
        const tabBtn = e.target.closest('[data-tab-target], [data-bs-toggle="tab"]');
        if (tabBtn) {
            e.preventDefault();
            const targetSelector = tabBtn.getAttribute('data-tab-target') || tabBtn.getAttribute('data-bs-target');
            const tabList = tabBtn.closest('[role="tablist"]');
            if (tabList) {
                tabList.querySelectorAll('[role="tab"]').forEach(btn => {
                    const isActive = btn === tabBtn;
                    btn.setAttribute('aria-selected', isActive ? 'true' : 'false');
                    btn.classList.toggle('bg-emerald-500/15', isActive);
                    btn.classList.toggle('text-emerald-400', isActive);
                    btn.classList.toggle('border-emerald-500/50', isActive);
                    btn.classList.toggle('text-slate-400', !isActive);
                    btn.classList.toggle('border-transparent', !isActive);
                });
            }
            const targetPane = resolveModal(targetSelector);
            if (targetPane && targetPane.parentElement) {
                Array.from(targetPane.parentElement.children).forEach(pane => {
                    if (pane === targetPane) {
                        pane.classList.remove('hidden');
                        pane.classList.add('block');
                    } else if (pane.getAttribute('role') === 'tabpanel' || pane.classList.contains('tab-pane')) {
                        pane.classList.add('hidden');
                        pane.classList.remove('block');
                    }
                });
            }
            return;
        }
    });

    document.addEventListener('keydown', function (e) {
        const lb = document.getElementById('glycon-lightbox');
        const lbOpen = lb && !lb.classList.contains('hidden');
        if (lbOpen) {
            if (e.key === 'Escape') closeLightbox();
            if (e.key === 'ArrowLeft') stepLightbox(-1);
            if (e.key === 'ArrowRight') stepLightbox(1);
            return;
        }

        if (e.key === 'Escape') {
            if (activeDialogResolver) {
                activeDialogResolver();
                return;
            }
            const openModals = document.querySelectorAll('.glycon-modal:not(.hidden)');
            if (openModals.length > 0) {
                closeModal(openModals[openModals.length - 1]);
            }
            const themeMenu = document.getElementById('glycon-theme-menu');
            if (themeMenu && !themeMenu.classList.contains('hidden')) {
                themeMenu.classList.add('hidden');
            }
        }
    });

    // -------------------------------------------------------------------------
    // 6. Multi-Theme Engine (8 Built-in Tactical & Daylight Profiles)
    // -------------------------------------------------------------------------
    const THEME_STORAGE_KEY = 'glycon_theme';
    const THEMES = [
        {
            id: 'emerald',
            name: 'Tactical Emerald',
            subtitle: 'Deep Slate & Emerald Green',
            mode: 'dark',
            colors: { bg: '#020617', surface: '#0f172a', primary: '#10b981', secondary: '#06b6d4' }
        },
        {
            id: 'obsidian',
            name: 'Cyber Matrix',
            subtitle: 'OLED Black & Phosphor Green',
            mode: 'dark',
            colors: { bg: '#030705', surface: '#09130d', primary: '#22c55e', secondary: '#84cc16' }
        },
        {
            id: 'cobalt',
            name: 'Cobalt Night Ops',
            subtitle: 'Deep Navy & Electric Blue',
            mode: 'dark',
            colors: { bg: '#040914', surface: '#0b1427', primary: '#3b82f6', secondary: '#0ea5e9' }
        },
        {
            id: 'crimson',
            name: 'Crimson Red Team',
            subtitle: 'Warm Carbon & Adversary Red',
            mode: 'dark',
            colors: { bg: '#090608', surface: '#130e11', primary: '#ef4444', secondary: '#f97316' }
        },
        {
            id: 'phantom',
            name: 'Phantom Violet',
            subtitle: 'Deep Amethyst & Neon Purple',
            mode: 'dark',
            colors: { bg: '#080512', surface: '#120c24', primary: '#a855f7', secondary: '#ec4899' }
        },
        {
            id: 'amber',
            name: 'Amber Ghost',
            subtitle: 'Carbon Bronze & Tactical Gold',
            mode: 'dark',
            colors: { bg: '#0a0805', surface: '#14110c', primary: '#f59e0b', secondary: '#eab308' }
        },
        {
            id: 'nord',
            name: 'Arctic Nord',
            subtitle: 'Polar Night & Frost Ice Blue',
            mode: 'dark',
            colors: { bg: '#1f232c', surface: '#2e3440', primary: '#88c0d0', secondary: '#8fbcbb' }
        },
        {
            id: 'daylight',
            name: 'Daylight Ops',
            subtitle: 'High-Contrast Light & Cobalt',
            mode: 'light',
            colors: { bg: '#f1f5f9', surface: '#ffffff', primary: '#0284c7', secondary: '#0d9488' }
        }
    ];

    function getTheme() {
        try {
            const saved = localStorage.getItem(THEME_STORAGE_KEY);
            if (saved && THEMES.some(t => t.id === saved)) {
                return saved;
            }
        } catch (e) {}
        return 'emerald';
    }

    function applyThemeAttributes(themeId) {
        const themeObj = THEMES.find(t => t.id === themeId) || THEMES[0];
        const root = document.documentElement;
        root.setAttribute('data-theme', themeObj.id);
        if (themeObj.mode === 'light') {
            root.classList.remove('dark');
        } else {
            root.classList.add('dark');
        }
        return themeObj;
    }

    function syncThemeUI(activeId) {
        const activeTheme = THEMES.find(t => t.id === activeId) || THEMES[0];

        // Update navbar button label & swatch
        const navLabel = document.getElementById('glycon-theme-current-name');
        if (navLabel) navLabel.textContent = activeTheme.name;

        const navSwatch = document.getElementById('glycon-theme-current-swatch');
        if (navSwatch) {
            navSwatch.style.backgroundColor = activeTheme.colors.primary;
            navSwatch.style.boxShadow = `0 0 8px ${activeTheme.colors.primary}80`;
        }

        // Update dropdown items & settings gallery cards
        document.querySelectorAll('[data-theme-choice]').forEach(btn => {
            const isSelected = btn.getAttribute('data-theme-choice') === activeTheme.id;
            btn.setAttribute('aria-pressed', isSelected ? 'true' : 'false');
            const checkEl = btn.querySelector('.theme-active-indicator');
            if (checkEl) {
                checkEl.classList.toggle('opacity-100', isSelected);
                checkEl.classList.toggle('opacity-0', !isSelected);
            }
            if (btn.classList.contains('theme-gallery-card')) {
                btn.classList.toggle('border-emerald-500', isSelected);
                btn.classList.toggle('ring-2', isSelected);
                btn.classList.toggle('ring-emerald-500/25', isSelected);
                btn.classList.toggle('border-slate-800', !isSelected);
            } else {
                btn.classList.toggle('bg-emerald-500/15', isSelected);
                btn.classList.toggle('text-emerald-400', isSelected);
                btn.classList.toggle('border-emerald-500/30', isSelected);
                btn.classList.toggle('text-slate-300', !isSelected);
                btn.classList.toggle('border-transparent', !isSelected);
            }
        });
    }

    function setTheme(themeId, notify = true) {
        const themeObj = applyThemeAttributes(themeId);
        try {
            localStorage.setItem(THEME_STORAGE_KEY, themeObj.id);
        } catch (e) {}
        syncThemeUI(themeObj.id);
        if (notify) {
            toast('Theme Activated', `${themeObj.name} — ${themeObj.subtitle}`, 'success', 2400);
        }
    }

    function buildSwatchDots(theme) {
        const wrap = document.createElement('span');
        wrap.className = 'inline-flex items-center -space-x-1 shrink-0';
        [theme.colors.bg, theme.colors.primary, theme.colors.secondary].forEach((hex, idx) => {
            const dot = document.createElement('span');
            dot.className = 'w-3.5 h-3.5 rounded-full border border-slate-700/80 shadow-sm';
            dot.style.backgroundColor = hex;
            dot.style.zIndex = String(3 - idx);
            wrap.appendChild(dot);
        });
        return wrap;
    }

    function populateThemeInterfaces() {
        const currentId = getTheme();
        applyThemeAttributes(currentId);

        // 1. Populate header dropdown menu if present
        const dropdownList = document.getElementById('glycon-theme-list');
        if (dropdownList) {
            dropdownList.textContent = '';
            THEMES.forEach(theme => {
                const btn = document.createElement('button');
                btn.type = 'button';
                btn.setAttribute('data-theme-choice', theme.id);
                btn.className = 'w-full flex items-center justify-between gap-3 px-3 py-2 rounded-lg text-left text-xs border transition-all hover:bg-slate-800/80';

                const left = document.createElement('div');
                left.className = 'flex items-center gap-2.5 min-w-0';
                left.appendChild(buildSwatchDots(theme));

                const textWrap = document.createElement('div');
                textWrap.className = 'min-w-0';
                const title = document.createElement('p');
                title.className = 'font-semibold text-slate-100 truncate';
                title.textContent = theme.name;
                const sub = document.createElement('p');
                sub.className = 'text-[10px] text-slate-400 truncate';
                sub.textContent = theme.subtitle;
                textWrap.appendChild(title);
                textWrap.appendChild(sub);
                left.appendChild(textWrap);

                const badge = document.createElement('span');
                badge.className = 'theme-active-indicator text-emerald-400 font-mono text-xs font-bold opacity-0 transition-opacity shrink-0';
                badge.textContent = '✓';

                btn.appendChild(left);
                btn.appendChild(badge);
                btn.addEventListener('click', () => {
                    setTheme(theme.id, true);
                    const menu = document.getElementById('glycon-theme-menu');
                    if (menu) menu.classList.add('hidden');
                });
                dropdownList.appendChild(btn);
            });
        }

        // 2. Populate Settings page theme gallery if present
        const galleryGrid = document.getElementById('glycon-theme-gallery');
        if (galleryGrid) {
            galleryGrid.textContent = '';
            THEMES.forEach(theme => {
                const card = document.createElement('button');
                card.type = 'button';
                card.setAttribute('data-theme-choice', theme.id);
                card.className = 'theme-gallery-card group relative flex flex-col justify-between p-3.5 rounded-xl bg-slate-950/70 hover:bg-slate-900 border border-slate-800 text-left transition-all';

                // Mini UI preview bar
                const preview = document.createElement('div');
                preview.className = 'w-full h-12 rounded-lg border border-slate-700/60 mb-3 p-2 flex flex-col justify-between overflow-hidden shadow-inner';
                preview.style.backgroundColor = theme.colors.bg;

                const topRow = document.createElement('div');
                topRow.className = 'flex items-center justify-between';

                const pillGroup = document.createElement('div');
                pillGroup.className = 'flex items-center gap-1';
                const pDot = document.createElement('span');
                pDot.className = 'w-2.5 h-2.5 rounded-full';
                pDot.style.backgroundColor = theme.colors.primary;
                const sDot = document.createElement('span');
                sDot.className = 'w-2.5 h-2.5 rounded-full';
                sDot.style.backgroundColor = theme.colors.secondary;
                pillGroup.appendChild(pDot);
                pillGroup.appendChild(sDot);

                const modeTag = document.createElement('span');
                modeTag.className = 'text-[9px] font-mono uppercase px-1.5 py-0.2 rounded';
                modeTag.style.backgroundColor = theme.colors.surface;
                modeTag.style.color = theme.colors.primary;
                modeTag.textContent = theme.mode;

                topRow.appendChild(pillGroup);
                topRow.appendChild(modeTag);

                const bottomBar = document.createElement('div');
                bottomBar.className = 'h-2 w-2/3 rounded-full';
                bottomBar.style.backgroundColor = theme.colors.surface;
                bottomBar.style.border = `1px solid ${theme.colors.primary}55`;

                preview.appendChild(topRow);
                preview.appendChild(bottomBar);

                const infoRow = document.createElement('div');
                infoRow.className = 'flex items-start justify-between gap-2 w-full';

                const textCol = document.createElement('div');
                textCol.className = 'min-w-0';
                const nameEl = document.createElement('p');
                nameEl.className = 'text-xs font-semibold text-slate-100 truncate';
                nameEl.textContent = theme.name;
                const subEl = document.createElement('p');
                subEl.className = 'text-[11px] text-slate-400 truncate mt-0.5';
                subEl.textContent = theme.subtitle;
                textCol.appendChild(nameEl);
                textCol.appendChild(subEl);

                const checkBadge = document.createElement('span');
                checkBadge.className = 'theme-active-indicator px-1.5 py-0.5 rounded text-[10px] font-mono font-semibold bg-emerald-500/15 text-emerald-400 border border-emerald-500/30 opacity-0 transition-opacity shrink-0';
                checkBadge.textContent = 'Active';

                infoRow.appendChild(textCol);
                infoRow.appendChild(checkBadge);

                card.appendChild(preview);
                card.appendChild(infoRow);
                card.addEventListener('click', () => setTheme(theme.id, true));
                galleryGrid.appendChild(card);
            });
        }

        // Toggle dropdown menu button
        const toggleBtn = document.getElementById('glycon-theme-btn');
        const menuEl = document.getElementById('glycon-theme-menu');
        if (toggleBtn && menuEl) {
            toggleBtn.addEventListener('click', (e) => {
                e.stopPropagation();
                menuEl.classList.toggle('hidden');
            });
            document.addEventListener('click', (e) => {
                if (!menuEl.classList.contains('hidden') && !menuEl.contains(e.target) && !toggleBtn.contains(e.target)) {
                    menuEl.classList.add('hidden');
                }
            });
        }

        syncThemeUI(currentId);
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', populateThemeInterfaces);
    } else {
        populateThemeInterfaces();
    }

    // -------------------------------------------------------------------------
    // 8. ANSI Escape Sequence & Task Output Formatter
    // -------------------------------------------------------------------------
    const ANSI_FG_COLORS = {
        30: '#64748b', // black/slate
        31: '#f43f5e', // red
        32: '#10b981', // green
        33: '#f59e0b', // yellow/amber
        34: '#3b82f6', // blue
        35: '#d946ef', // magenta
        36: '#06b6d4', // cyan
        37: '#e2e8f0', // white
        90: '#94a3b8', // bright black (gray)
        91: '#fb7185', // bright red
        92: '#34d399', // bright green
        93: '#fbbf24', // bright yellow
        94: '#38bdf8', // bright blue
        95: '#e879f9', // bright magenta
        96: '#22d3ee', // bright cyan
        97: '#f8fafc'  // bright white
    };

    const ANSI_BG_COLORS = {
        40: 'rgba(15, 23, 42, 0.85)',
        41: 'rgba(225, 29, 72, 0.28)',
        42: 'rgba(16, 185, 129, 0.25)',
        43: 'rgba(245, 158, 11, 0.25)',
        44: 'rgba(59, 130, 246, 0.28)',
        45: 'rgba(217, 70, 239, 0.25)',
        46: 'rgba(6, 182, 212, 0.25)',
        47: 'rgba(226, 232, 240, 0.2)',
        100: 'rgba(71, 85, 105, 0.35)',
        101: 'rgba(244, 63, 94, 0.35)',
        102: 'rgba(52, 211, 153, 0.3)',
        103: 'rgba(251, 191, 36, 0.3)',
        104: 'rgba(56, 189, 248, 0.3)',
        105: 'rgba(232, 121, 249, 0.3)',
        106: 'rgba(34, 211, 238, 0.3)',
        107: 'rgba(248, 250, 252, 0.25)'
    };

    function ansi256ToHex(n) {
        if (n < 0 || n > 255) return null;
        const std = [
            '#1e293b', '#f43f5e', '#10b981', '#f59e0b', '#3b82f6', '#d946ef', '#06b6d4', '#e2e8f0',
            '#64748b', '#fb7185', '#34d399', '#fbbf24', '#38bdf8', '#e879f9', '#22d3ee', '#f8fafc'
        ];
        if (n < 16) return std[n];
        if (n >= 232) {
            const v = Math.round(((n - 232) / 23) * 235 + 20);
            return `rgb(${v}, ${v}, ${v})`;
        }
        const idx = n - 16;
        const r = Math.floor(idx / 36);
        const g = Math.floor((idx % 36) / 6);
        const b = idx % 6;
        const toVal = (c) => (c === 0 ? 0 : 55 + c * 40);
        return `rgb(${toVal(r)}, ${toVal(g)}, ${toVal(b)})`;
    }

    function normalizeEscapedAnsiText(input) {
        if (input === null || input === undefined) return '';
        let str = String(input);
        // Unescape literal \u001b / \x1b if double-encoded
        if (/\\u001b|\\x1b/i.test(str)) {
            str = str.replace(/\\u001b/gi, '\x1b').replace(/\\x1b/gi, '\x1b');
        }
        // Handle broken leading "b[1;32m" without ESC prefix at start of string
        if (/^b\[[0-9;]+m/.test(str)) {
            str = '\x1b' + str.slice(1);
        }
        // If literal \r\n or \n appear alongside escaped ANSI (or no actual newline), unescape them
        if (str.includes('\\r\\n') || (!str.includes('\n') && str.includes('\\n'))) {
            str = str.replace(/\\r\\n/g, '\n').replace(/\\n/g, '\n').replace(/\\t/g, '\t');
        }
        str = str.replace(/\r\n/g, '\n').replace(/\r/g, '');
        // Strip non-printable control characters except \n, \t, \x1b
        str = str.replace(/[\x00-\x08\x0B\x0C\x0E-\x1A\x1C-\x1F\x7F]/g, '');
        // Strip non-SGR CSI control sequences (cursor movement, clear screen, etc.)
        str = str.replace(/\x1b\[[0-9;?]*[A-Za-ln-z]/g, '');
        return str;
    }

    function ansiToHtml(input) {
        const text = normalizeEscapedAnsiText(input);
        if (!text) return '';
        if (!text.includes('\x1b[')) {
            return escapeHtml(text);
        }

        const state = {
            bold: false,
            dim: false,
            italic: false,
            underline: false,
            fg: null,
            bg: null
        };

        function buildStyle() {
            const styles = [];
            let fgColor = state.fg;
            // Brighten standard 30-37 colors when bold is active
            if (state.bold && fgColor && state.fgCode >= 30 && state.fgCode <= 37) {
                fgColor = ANSI_FG_COLORS[state.fgCode + 60] || fgColor;
            }
            if (fgColor) styles.push(`color:${fgColor}`);
            if (state.bg) styles.push(`background-color:${state.bg};padding:0 2px;border-radius:2px`);
            if (state.bold) styles.push('font-weight:700');
            if (state.dim) styles.push('opacity:0.75');
            if (state.italic) styles.push('font-style:italic');
            if (state.underline) styles.push('text-decoration:underline');
            return styles.join(';');
        }

        const regex = /\x1b\[([0-9;]*)m/g;
        let lastIndex = 0;
        let html = '';
        let match;

        while ((match = regex.exec(text)) !== null) {
            if (match.index > lastIndex) {
                const chunk = escapeHtml(text.slice(lastIndex, match.index));
                const style = buildStyle();
                html += style ? `<span style="${style}">${chunk}</span>` : chunk;
            }
            lastIndex = regex.lastIndex;

            const rawCodes = match[1];
            const codes = rawCodes === '' ? [0] : rawCodes.split(';').map(c => (c === '' ? 0 : parseInt(c, 10)));

            for (let i = 0; i < codes.length; i++) {
                const code = codes[i];
                if (code === 0) {
                    state.bold = false;
                    state.dim = false;
                    state.italic = false;
                    state.underline = false;
                    state.fg = null;
                    state.fgCode = null;
                    state.bg = null;
                } else if (code === 1) {
                    state.bold = true;
                } else if (code === 2) {
                    state.dim = true;
                } else if (code === 3) {
                    state.italic = true;
                } else if (code === 4) {
                    state.underline = true;
                } else if (code === 22) {
                    state.bold = false;
                    state.dim = false;
                } else if (code === 23) {
                    state.italic = false;
                } else if (code === 24) {
                    state.underline = false;
                } else if (code === 39) {
                    state.fg = null;
                    state.fgCode = null;
                } else if (code === 49) {
                    state.bg = null;
                } else if (ANSI_FG_COLORS[code]) {
                    state.fg = ANSI_FG_COLORS[code];
                    state.fgCode = code;
                } else if (ANSI_BG_COLORS[code]) {
                    state.bg = ANSI_BG_COLORS[code];
                } else if ((code === 38 || code === 48) && i + 1 < codes.length) {
                    const mode = codes[i + 1];
                    if (mode === 5 && i + 2 < codes.length) {
                        const col = ansi256ToHex(codes[i + 2]);
                        if (code === 38) { state.fg = col; state.fgCode = null; }
                        else { state.bg = col; }
                        i += 2;
                    } else if (mode === 2 && i + 4 < codes.length) {
                        const r = Math.min(255, Math.max(0, codes[i + 2] || 0));
                        const g = Math.min(255, Math.max(0, codes[i + 3] || 0));
                        const b = Math.min(255, Math.max(0, codes[i + 4] || 0));
                        const col = `rgb(${r},${g},${b})`;
                        if (code === 38) { state.fg = col; state.fgCode = null; }
                        else { state.bg = col; }
                        i += 4;
                    }
                }
            }
        }

        if (lastIndex < text.length) {
            const chunk = escapeHtml(text.slice(lastIndex));
            const style = buildStyle();
            html += style ? `<span style="${style}">${chunk}</span>` : chunk;
        }

        return html;
    }

    function tryExtractLeadingJson(str) {
        if (!str || typeof str !== 'string') return null;
        const trimmed = str.trim();
        if (!trimmed.startsWith('{')) return null;

        try {
            return { parsed: JSON.parse(trimmed), trailing: '' };
        } catch (_) {
            // Try matching top-level JSON object in case stderr/traceback was appended after JSON
            let depth = 0;
            let inString = false;
            let escaped = false;
            for (let i = 0; i < trimmed.length; i++) {
                const ch = trimmed[i];
                if (inString) {
                    if (escaped) {
                        escaped = false;
                    } else if (ch === '\\') {
                        escaped = true;
                    } else if (ch === '"') {
                        inString = false;
                    }
                } else if (ch === '"') {
                    inString = true;
                } else if (ch === '{') {
                    depth++;
                } else if (ch === '}') {
                    depth--;
                    if (depth === 0) {
                        const jsonPart = trimmed.slice(0, i + 1);
                        const rest = trimmed.slice(i + 1).trim();
                        try {
                            return { parsed: JSON.parse(jsonPart), trailing: rest };
                        } catch (__) {
                            return null;
                        }
                    }
                }
            }
        }
        return null;
    }

    function formatTaskOutput(rawOutput, parentMessage = '') {
        if (rawOutput === null || rawOutput === undefined || String(rawOutput).trim() === '') {
            return '';
        }
        const str = String(rawOutput);
        const extracted = tryExtractLeadingJson(str);

        if (extracted && extracted.parsed && typeof extracted.parsed === 'object' && !Array.isArray(extracted.parsed)) {
            const obj = extracted.parsed;
            const trailing = extracted.trailing;
            const sections = [];

            // Primary stream output fields
            const primaryText = [obj.output, obj.stdout, typeof obj.result === 'string' ? obj.result : '']
                .filter(Boolean)
                .join('\n');
            const errText = [obj.error, obj.stderr, obj.hint]
                .filter(Boolean)
                .join('\n');

            // Metadata pills (tool, exit_code, staged_as, staged_at, action, etc.)
            const metaBadges = [];
            if (obj.tool) {
                metaBadges.push(`<span class="px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 text-[11px] font-mono">Tool: ${escapeHtml(obj.tool)}</span>`);
            }
            if (obj.exit_code !== undefined && obj.exit_code !== null) {
                const ok = Number(obj.exit_code) === 0;
                metaBadges.push(`<span class="px-2 py-0.5 rounded ${ok ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30' : 'bg-rose-500/15 text-rose-300 border-rose-500/30'} border text-[11px] font-mono">Exit: ${escapeHtml(obj.exit_code)}</span>`);
            }
            if (obj.returncode !== undefined && obj.returncode !== null) {
                const ok = Number(obj.returncode) === 0;
                metaBadges.push(`<span class="px-2 py-0.5 rounded ${ok ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30' : 'bg-rose-500/15 text-rose-300 border-rose-500/30'} border text-[11px] font-mono">Return: ${escapeHtml(obj.returncode)}</span>`);
            }
            if (obj.action) {
                metaBadges.push(`<span class="px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700 text-[11px] font-mono">Action: ${escapeHtml(obj.action)}</span>`);
            }
            if (obj.staged_as) {
                metaBadges.push(`<span class="px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700 text-[11px] font-mono">Staged: ${escapeHtml(obj.staged_as)}</span>`);
            }
            if (obj.raw_size) {
                const kb = (Number(obj.raw_size) / 1024).toFixed(1);
                metaBadges.push(`<span class="px-2 py-0.5 rounded bg-slate-800 text-slate-400 border border-slate-700 text-[11px] font-mono">Size: ${escapeHtml(kb)} KB</span>`);
            }

            if (metaBadges.length > 0) {
                sections.push(`<div class="flex flex-wrap items-center gap-1.5 mt-2">${metaBadges.join('')}</div>`);
            }

            if (obj.message && obj.message !== parentMessage) {
                sections.push(`<div class="mt-2 text-xs text-slate-200 font-mono">${ansiToHtml(obj.message)}</div>`);
            }

            // Structured risk findings (e.g. parsed winPEAS high_risk / medium_risk)
            if (Array.isArray(obj.high_risk) && obj.high_risk.length > 0) {
                const items = obj.high_risk.map(item => `<li class="py-1 border-b border-slate-800/60 last:border-0">${ansiToHtml(String(item))}</li>`).join('');
                sections.push(`
                    <div class="mt-2.5 p-3 rounded-lg bg-rose-950/20 border border-rose-500/30">
                        <div class="text-[11px] font-semibold uppercase tracking-wider text-rose-400 mb-1.5">High Risk Findings (${obj.high_risk.length})</div>
                        <ul class="text-xs font-mono text-slate-200 space-y-0.5 overflow-x-auto">${items}</ul>
                    </div>
                `);
            }

            if (Array.isArray(obj.medium_risk) && obj.medium_risk.length > 0) {
                const items = obj.medium_risk.map(item => `<li class="py-1 border-b border-slate-800/60 last:border-0">${ansiToHtml(String(item))}</li>`).join('');
                sections.push(`
                    <div class="mt-2.5 p-3 rounded-lg bg-amber-950/20 border border-amber-500/30">
                        <div class="text-[11px] font-semibold uppercase tracking-wider text-amber-400 mb-1.5">Medium Risk Findings (${obj.medium_risk.length})</div>
                        <ul class="text-xs font-mono text-slate-300 space-y-0.5 overflow-x-auto">${items}</ul>
                    </div>
                `);
            }

            if (primaryText) {
                sections.push(`<pre class="mt-2 p-3 rounded-lg bg-slate-950 border border-slate-800/80 text-slate-200 text-xs font-mono overflow-x-auto whitespace-pre leading-relaxed">${ansiToHtml(primaryText)}</pre>`);
            }

            if (errText) {
                sections.push(`<pre class="mt-2 p-3 rounded-lg bg-rose-950/30 border border-rose-500/30 text-rose-300 text-xs font-mono overflow-x-auto whitespace-pre-wrap break-words leading-relaxed">${ansiToHtml(errText)}</pre>`);
            }

            // Render any remaining custom fields cleanly (without raw JSON syntax)
            const handledKeys = new Set([
                'output', 'stdout', 'result', 'error', 'stderr', 'hint',
                'tool', 'exit_code', 'returncode', 'action', 'staged_as', 'staged_at',
                'raw_size', 'status', 'message', 'high_risk', 'medium_risk'
            ]);
            const extraEntries = Object.entries(obj).filter(([k, v]) => !handledKeys.has(k) && v !== null && v !== undefined && v !== '');
            if (extraEntries.length > 0) {
                const rows = extraEntries.map(([k, v]) => {
                    const valStr = typeof v === 'object' ? JSON.stringify(v) : String(v);
                    return `<div class="flex flex-col sm:flex-row sm:items-baseline gap-1 sm:gap-3 py-1 border-b border-slate-800/60 last:border-0">
                        <span class="text-[11px] font-semibold uppercase tracking-wider text-slate-400 shrink-0">${escapeHtml(k)}:</span>
                        <span class="text-xs font-mono text-slate-200 break-all">${ansiToHtml(valStr)}</span>
                    </div>`;
                }).join('');
                sections.push(`<div class="mt-2 p-2.5 rounded-lg bg-slate-950 border border-slate-800/80">${rows}</div>`);
            }

            if (trailing) {
                sections.push(`<pre class="mt-2 p-3 rounded-lg bg-slate-950 border border-slate-800/80 text-amber-300 text-xs font-mono overflow-x-auto whitespace-pre-wrap break-words leading-relaxed">${ansiToHtml(trailing)}</pre>`);
            }

            return sections.join('');
        }

        // Plain text / ANSI terminal output
        return `<pre class="mt-2 p-3 rounded-lg bg-slate-950 border border-slate-800/80 text-slate-200 text-xs font-mono overflow-x-auto whitespace-pre leading-relaxed">${ansiToHtml(str)}</pre>`;
    }

    // Expose GlyconUI globally
    window.GlyconUI = {
        escapeHtml,
        ansiToHtml,
        formatTaskOutput,
        toast,
        confirm: confirmDialog,
        prompt: promptDialog,
        openModal,
        closeModal,
        openLightbox,
        closeLightbox,
        THEMES,
        getTheme,
        setTheme
    };

    // Backward-compatible shims for existing scripts
    window.showToast = function (title, message, type) {
        GlyconUI.toast(title, message, type);
    };
    window.showNotification = function (message, type) {
        GlyconUI.toast('Notification', message, type);
    };
    window.bootstrap = {
        Modal: class {
            constructor(el) { this.el = el; }
            show() { GlyconUI.openModal(this.el); }
            hide() { GlyconUI.closeModal(this.el); }
            static getInstance(el) { return new window.bootstrap.Modal(el); }
        },
        Toast: class {
            constructor(el) { this.el = el; }
            show() {}
        },
        Tooltip: class {
            constructor() {}
        }
    };
})();
