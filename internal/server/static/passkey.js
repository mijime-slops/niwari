// Niwari passkey client. No external asset is used: base64url and
// ArrayBuffer conversions are implemented here so the server can speak the
// standard WebAuthn JSON shapes.
(function () {
  "use strict";

  function b64urlToBuffer(value) {
    var base64 = String(value).replace(/-/g, "+").replace(/_/g, "/");
    var remainder = base64.length % 4;
    if (remainder) {
      base64 += "====".slice(remainder);
    }
    var binary = window.atob(base64);
    var bytes = new Uint8Array(binary.length);
    for (var i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
  }

  function bufferToB64url(buffer) {
    var bytes = new Uint8Array(buffer);
    var binary = "";
    var chunk = 0x8000;
    for (var i = 0; i < bytes.length; i += chunk) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return window
      .btoa(binary)
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");
  }

  function csrfToken() {
    var meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  function decodeIds(list) {
    if (!Array.isArray(list)) {
      return;
    }
    list.forEach(function (entry) {
      if (entry && entry.id) {
        entry.id = b64urlToBuffer(entry.id);
      }
    });
  }

  function prepareCreation(options) {
    var publicKey = options.publicKey;
    publicKey.challenge = b64urlToBuffer(publicKey.challenge);
    if (publicKey.user && publicKey.user.id) {
      publicKey.user.id = b64urlToBuffer(publicKey.user.id);
    }
    decodeIds(publicKey.excludeCredentials);
    return publicKey;
  }

  function prepareRequest(options) {
    var publicKey = options.publicKey;
    publicKey.challenge = b64urlToBuffer(publicKey.challenge);
    decodeIds(publicKey.allowCredentials);
    return publicKey;
  }

  function serializeAttestation(credential) {
    var transports = [];
    if (typeof credential.response.getTransports === "function") {
      transports = credential.response.getTransports();
    }
    return {
      id: credential.id,
      rawId: bufferToB64url(credential.rawId),
      type: credential.type,
      response: {
        clientDataJSON: bufferToB64url(credential.response.clientDataJSON),
        attestationObject: bufferToB64url(credential.response.attestationObject),
        transports: transports
      },
      clientExtensionResults: credential.getClientExtensionResults
        ? credential.getClientExtensionResults()
        : {},
      authenticatorAttachment: credential.authenticatorAttachment || undefined
    };
  }

  function serializeAssertion(credential) {
    var response = {
      clientDataJSON: bufferToB64url(credential.response.clientDataJSON),
      authenticatorData: bufferToB64url(credential.response.authenticatorData),
      signature: bufferToB64url(credential.response.signature)
    };
    if (credential.response.userHandle) {
      response.userHandle = bufferToB64url(credential.response.userHandle);
    }
    return {
      id: credential.id,
      rawId: bufferToB64url(credential.rawId),
      type: credential.type,
      response: response,
      clientExtensionResults: credential.getClientExtensionResults
        ? credential.getClientExtensionResults()
        : {},
      authenticatorAttachment: credential.authenticatorAttachment || undefined
    };
  }

  function requestJSON(url, body) {
    var headers = { "Content-Type": "application/json" };
    var token = csrfToken();
    if (token) {
      headers["X-CSRF-Token"] = token;
    }
    return window
      .fetch(url, {
        method: "POST",
        credentials: "same-origin",
        headers: headers,
        body: JSON.stringify(body || {})
      })
      .then(function (response) {
        return response
          .json()
          .catch(function () {
            return null;
          })
          .then(function (payload) {
            if (!response.ok) {
              var message = payload && payload.error ? payload.error : "HTTP " + response.status;
              throw new Error(message);
            }
            return payload;
          });
      });
  }

  function setStatus(element, text, busy) {
    if (!element) {
      return;
    }
    element.textContent = text || "";
    element.hidden = !text;
    if (busy !== undefined) {
      element.setAttribute("aria-busy", busy ? "true" : "false");
    }
  }

  function unsupported() {
    return !(window.PublicKeyCredential && navigator.credentials && navigator.credentials.create);
  }

  function wireLogin() {
    var root = document.getElementById("passkey-login");
    var button = document.getElementById("passkey-login-button");
    if (!root || !button) {
      return;
    }
    var status = document.getElementById("passkey-login-status");
    if (unsupported()) {
      button.hidden = true;
      setStatus(status, root.getAttribute("data-unsupported"), false);
      return;
    }
    var working = root.getAttribute("data-working");
    var failed = root.getAttribute("data-failed");
    button.addEventListener("click", function () {
      button.disabled = true;
      setStatus(status, working, true);
      requestJSON("/niwari/passkey/login/begin", {})
        .then(function (options) {
          return navigator.credentials.get({ publicKey: prepareRequest(options) });
        })
        .then(function (credential) {
          return requestJSON("/niwari/passkey/login/finish", serializeAssertion(credential));
        })
        .then(function (result) {
          window.location.assign((result && result.redirect) || "/niwari/home");
        })
        .catch(function (error) {
          setStatus(status, error && error.message ? error.message : failed, false);
          button.disabled = false;
        });
    });
  }

  function wireHome() {
    var root = document.getElementById("passkey-home");
    if (!root) {
      return;
    }
    var status = document.getElementById("passkey-home-status");
    var form = document.getElementById("passkey-register-form");
    var submit = document.getElementById("passkey-register-button");
    if (unsupported()) {
      if (submit) {
        submit.disabled = true;
      }
      setStatus(status, root.getAttribute("data-unsupported"), false);
    } else if (form && submit) {
      var working = root.getAttribute("data-working");
      var failed = root.getAttribute("data-failed");
      form.addEventListener("submit", function (event) {
        event.preventDefault();
        var passwordField = form.elements.namedItem("password");
        var nameField = form.elements.namedItem("name");
        var password = passwordField ? passwordField.value : "";
        var name = nameField ? nameField.value : "";
        submit.disabled = true;
        setStatus(status, working, true);
        requestJSON("/niwari/passkey/register/begin", {})
          .then(function (options) {
            return navigator.credentials.create({ publicKey: prepareCreation(options) });
          })
          .then(function (credential) {
            return requestJSON("/niwari/passkey/register/finish", {
              password: password,
              name: name,
              credential: serializeAttestation(credential)
            });
          })
          .then(function (result) {
            window.location.assign((result && result.redirect) || "/niwari/home");
          })
          .catch(function (error) {
            setStatus(status, error && error.message ? error.message : failed, false);
            submit.disabled = false;
          });
      });
    }

    // Password re-entry is already required by the form; confirm before a
    // destructive action as well.
    Array.prototype.forEach.call(document.querySelectorAll("form.passkey-delete"), function (deleteForm) {
      deleteForm.addEventListener("submit", function (event) {
        var message = deleteForm.getAttribute("data-confirm");
        if (message && !window.confirm(message)) {
          event.preventDefault();
        }
      });
    });
  }

  wireLogin();
  wireHome();
})();
