/**
 * Web VAPT Framework - Client Application Script
 * Provides real-time target validation, health heartbeat, and live assessment status polling.
 */

document.addEventListener('DOMContentLoaded', () => {
    initLiveTargetValidation();
    initSystemHealthHeartbeat();
    initAssessmentLiveStatusPolling();
});

/**
 * Setup debounced real-time target validation on input change.
 */
function initLiveTargetValidation() {
    const targetInput = document.getElementById('targetInput') || document.getElementById('scanTarget');
    const feedbackContainer = document.getElementById('targetValidationFeedback') || document.getElementById('scanTargetValidation');
    const badge = document.getElementById('validationStatusBadge');
    const message = document.getElementById('validationMessage');

    if (!targetInput) return;

    let debounceTimer = null;

    targetInput.addEventListener('input', (e) => {
        const value = e.target.value.trim();
        clearTimeout(debounceTimer);

        if (!value) {
            if (feedbackContainer && feedbackContainer.classList) {
                feedbackContainer.classList.add('d-none');
                feedbackContainer.classList.remove('d-flex');
            }
            return;
        }

        debounceTimer = setTimeout(() => {
            validateTargetViaApi(value, feedbackContainer, badge, message);
        }, 300);
    });
}

/**
 * Call backend validation API asynchronously.
 */
async function validateTargetViaApi(target, container, badge, message) {
    try {
        const response = await fetch('/api/target/validate', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Accept': 'application/json'
            },
            body: JSON.stringify({ target: target, check_dns: false })
        });

        const data = await response.json();
        if (container && container.classList) {
            container.classList.remove('d-none');
            container.classList.add('d-flex');
        }

        if (badge && message) {
            if (response.ok && data.is_valid) {
                badge.className = 'badge bg-emerald-dim text-emerald border border-emerald';
                badge.innerHTML = '<i class="bi bi-check-circle me-1"></i> VALID TARGET';
                message.innerHTML = `Normalized: <span class="text-cyan">${data.normalized_url}</span> (Host: ${data.hostname}, Port: ${data.port})`;
            } else {
                badge.className = 'badge bg-crimson-dim text-crimson border border-crimson';
                badge.innerHTML = '<i class="bi bi-x-circle me-1"></i> INVALID';
                message.innerHTML = data.reason || 'Malformed target syntax or unsupported scheme.';
            }
        }
    } catch (err) {
        console.debug('Target validation request offline or skipped:', err);
    }
}

/**
 * Periodic health heartbeat check.
 */
async function initSystemHealthHeartbeat() {
    const statusText = document.getElementById('system-status-text');
    if (!statusText) return;

    try {
        const res = await fetch('/api/health');
        if (res.ok) {
            const data = await res.json();
            if (data.status === 'healthy') {
                statusText.innerText = `ENGINE: READY (${data.version})`;
            } else {
                statusText.innerText = 'ENGINE: DEGRADED';
            }
        }
    } catch (e) {
        statusText.innerText = 'ENGINE: LOCAL MODE';
    }
}

/**
 * Live status polling on assessment result page.
 */
function initAssessmentLiveStatusPolling() {
    const resultContainer = document.getElementById('assessmentResultContainer');
    if (!resultContainer) return;

    const assessmentId = resultContainer.dataset.assessmentId;
    let currentStatus = resultContainer.dataset.status;

    if (!assessmentId || (currentStatus !== 'PENDING' && currentStatus !== 'RUNNING' && currentStatus !== 'INITIALIZED')) {
        return;
    }

    const pollInterval = setInterval(async () => {
        try {
            const res = await fetch(`/api/assessment/${assessmentId}/status`);
            if (res.ok) {
                const data = await res.json();
                if (data.status === 'COMPLETED' || data.status === 'FAILED') {
                    clearInterval(pollInterval);
                    window.location.reload();
                }
            }
        } catch (err) {
            console.debug('Status polling exception:', err);
        }
    }, 2500);
}
