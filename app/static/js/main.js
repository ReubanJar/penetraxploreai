document.addEventListener('DOMContentLoaded', function() {
    // Initialize UI components
    initUIComponents();

    // Initialize chat interface if on chat page
    initChatInterface();
});

function initUIComponents() {
    // Enable tooltips
    var tooltipTriggerList = [].slice.call(document.querySelectorAll('[data-bs-toggle="tooltip"]'));
    tooltipTriggerList.map(function (tooltipTriggerEl) {
        return new bootstrap.Tooltip(tooltipTriggerEl);
    });

    // Enable popovers
    var popoverTriggerList = [].slice.call(document.querySelectorAll('[data-bs-toggle="popover"]'));
    popoverTriggerList.map(function (popoverTriggerEl) {
        return new bootstrap.Popover(popoverTriggerEl);
    });

    // Auto-hide alerts
    setTimeout(function() {
        var alerts = document.querySelectorAll('.alert:not(.alert-permanent)');
        alerts.forEach(function(alert) {
            var bsAlert = new bootstrap.Alert(alert);
            bsAlert.close();
        });
    }, 5000);
}

function initChatInterface() {
    const chatContainer = document.getElementById('chat-container');
    if (!chatContainer) return;

    scrollToBottom();
    renderAIMessages();
    setupExampleQuestions();
    setupChatForm();
}

function scrollToBottom() {
    const chatContainer = document.getElementById('chat-container');
    if (chatContainer) {
        chatContainer.scrollTop = chatContainer.scrollHeight;
    }
}

function renderAIMessages() {
    const aiMessages = document.querySelectorAll('.ai-message .message-content');

    aiMessages.forEach(function(messageElement) {
        const originalText = messageElement.textContent.trim();
        if (!originalText) return;

        // Store the original text as a data attribute
        messageElement.setAttribute('data-original-text', originalText);

        // Clear the content
        messageElement.innerHTML = '';

        // Set styling
        messageElement.style.color = '#000000';
        messageElement.style.fontWeight = '400';

        // Start the typing animation
        typeMessage(messageElement, originalText, 0);
    });
}

function typeMessage(element, text, index) {
    // Add typing class to show cursor
    element.classList.add('typing');

    // If we've reached the end of the text, stop and remove cursor
    if (index >= text.length) {
        // Add a class to indicate typing is complete
        element.classList.remove('typing');
        element.classList.add('typing-done');
        return;
    }

    // Get the current character
    const char = text.charAt(index);

    // Create a text node for the character
    const charNode = document.createTextNode(char);
    element.appendChild(charNode);

    // Calculate delay based on character
    let delay = 20; // Base delay in milliseconds (faster)

    // Longer delay for punctuation to simulate natural typing
    if ('.!?'.includes(char)) {
        delay = 250;
    } else if (',;:)('.includes(char)) {
        delay = 120;
    } else if (char === ' ') {
        delay = 40;
    } else if (char === '\n') {
        delay = 150;
    }

    // Schedule the next character
    setTimeout(function() {
        typeMessage(element, text, index + 1);
    }, delay);
}

function setupExampleQuestions() {
    const exampleQuestions = document.querySelectorAll('.example-question');
    const messageInput = document.getElementById('message-input');
    const chatForm = document.getElementById('chat-form');

    exampleQuestions.forEach(function(question) {
        question.addEventListener('click', function(e) {
            e.preventDefault();
            if (messageInput && chatForm) {
                messageInput.value = question.textContent;
                chatForm.submit();
            }
        });
    });
}

function setupChatForm() {
    const chatForm = document.getElementById('chat-form');
    const messageInput = document.getElementById('message-input');
    const submitButton = document.getElementById('submit-button');
    const typingIndicator = document.getElementById('typing-indicator');

    if (chatForm && messageInput && submitButton) {
        chatForm.addEventListener('submit', function(e) {
            if (!messageInput.value.trim()) {
                e.preventDefault();
                return false;
            }

            if (typingIndicator) {
                typingIndicator.classList.remove('d-none');
            }

            submitButton.disabled = true;

            // Add event listener for when the page reloads after form submission
            window.addEventListener('load', function() {
                // This will run after the page reloads
                setTimeout(function() {
                    // Hide typing indicator if it's still visible
                    if (typingIndicator) {
                        typingIndicator.classList.add('d-none');
                    }

                    // Apply typing animation to the newest AI message
                    const aiMessages = document.querySelectorAll('.ai-message .message-content');
                    if (aiMessages.length > 0) {
                        const latestMessage = aiMessages[aiMessages.length - 1];
                        const text = latestMessage.textContent.trim();

                        if (text) {
                            latestMessage.innerHTML = '';
                            typeMessage(latestMessage, text, 0);
                        }
                    }

                    // Scroll to bottom
                    scrollToBottom();
                }, 500); // Small delay to ensure DOM is fully loaded
            }, { once: true }); // Only run once

            return true;
        });
    }
}
