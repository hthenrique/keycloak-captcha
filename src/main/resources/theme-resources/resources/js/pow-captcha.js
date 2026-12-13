(function () {
    "use strict";

    // Compact, zero-dependency FIPS 180-4 SHA-256 implementation (works in HTTP & HTTPS)
    var SHA256_FN_SOURCE = [
        "var K = new Uint32Array([",
        "0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,",
        "0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,",
        "0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,",
        "0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,",
        "0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,",
        "0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,",
        "0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,",
        "0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2",
        "]);",
        "var encoder = new TextEncoder();",
        "var W = new Uint32Array(64);",
        "function sha256Hex(str) {",
        "  var bytes = encoder.encode(str);",
        "  var len = bytes.length;",
        "  var bitLen = len * 8;",
        "  var paddedLen = ((len + 9 + 63) >> 6) << 6;",
        "  var buf = new Uint8Array(paddedLen);",
        "  buf.set(bytes);",
        "  buf[len] = 0x80;",
        "  var dv = new DataView(buf.buffer);",
        "  dv.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);",
        "  dv.setUint32(paddedLen - 4, bitLen >>> 0, false);",
        "  var h0=0x6a09e667,h1=0xbb67ae85,h2=0x3c6ef372,h3=0xa54ff53a,",
        "      h4=0x510e527f,h5=0x9b05688c,h6=0x1f83d9ab,h7=0x5be0cd19;",
        "  for (var offset = 0; offset < paddedLen; offset += 64) {",
        "    for (var i = 0; i < 16; i++) W[i] = dv.getUint32(offset + i * 4, false);",
        "    for (var i = 16; i < 64; i++) {",
        "      var s0 = ((W[i-15]>>>7)|(W[i-15]<<25)) ^ ((W[i-15]>>>18)|(W[i-15]<<14)) ^ (W[i-15]>>>3);",
        "      var s1 = ((W[i-2]>>>17)|(W[i-2]<<15)) ^ ((W[i-2]>>>19)|(W[i-2]<<13)) ^ (W[i-2]>>>10);",
        "      W[i] = (W[i-16] + s0 + W[i-7] + s1) >>> 0;",
        "    }",
        "    var a=h0,b=h1,c=h2,d=h3,e=h4,f=h5,g=h6,h=h7;",
        "    for (var i = 0; i < 64; i++) {",
        "      var S1 = ((e>>>6)|(e<<26)) ^ ((e>>>11)|(e<<21)) ^ ((e>>>25)|(e<<7));",
        "      var ch = (e & f) ^ ((~e) & g);",
        "      var temp1 = (h + S1 + ch + K[i] + W[i]) >>> 0;",
        "      var S0 = ((a>>>2)|(a<<30)) ^ ((a>>>13)|(a<<19)) ^ ((a>>>22)|(a<<10));",
        "      var maj = (a & b) ^ (a & c) ^ (b & c);",
        "      var temp2 = (S0 + maj) >>> 0;",
        "      h=g; g=f; f=e; e=(d+temp1)>>>0; d=c; c=b; b=a; a=(temp1+temp2)>>>0;",
        "    }",
        "    h0=(h0+a)>>>0; h1=(h1+b)>>>0; h2=(h2+c)>>>0; h3=(h3+d)>>>0;",
        "    h4=(h4+e)>>>0; h5=(h5+f)>>>0; h6=(h6+g)>>>0; h7=(h7+h)>>>0;",
        "  }",
        "  var out = [h0,h1,h2,h3,h4,h5,h6,h7];",
        "  var hex = '';",
        "  for (var j = 0; j < 8; j++) hex += ('00000000' + out[j].toString(16)).slice(-8);",
        "  return hex;",
        "}"
    ].join("\n");

    function solveWithWorker(challenge, onSuccess, onError) {
        var workerCode = SHA256_FN_SOURCE + "\n" +
            "self.onmessage = function(ev) {\n" +
            "  var c = ev.data;\n" +
            "  var start = Date.now();\n" +
            "  for (var n = 0; n <= c.maxNumber; n++) {\n" +
            "    if (sha256Hex(c.salt + n) === c.challenge) {\n" +
            "      self.postMessage({ found: true, number: n, tookMs: Date.now() - start });\n" +
            "      return;\n" +
            "    }\n" +
            "  }\n" +
            "  self.postMessage({ found: false });\n" +
            "};";

        var blob = new Blob([workerCode], { type: "application/javascript" });
        var url = URL.createObjectURL(blob);
        var worker = new Worker(url);

        worker.onmessage = function (ev) {
            URL.revokeObjectURL(url);
            worker.terminate();
            if (ev.data && ev.data.found) {
                onSuccess(ev.data.number, ev.data.tookMs);
            } else {
                onError(new Error("PoW solution not found"));
            }
        };

        worker.onerror = function (err) {
            URL.revokeObjectURL(url);
            worker.terminate();
            onError(err);
        };

        worker.postMessage(challenge);
    }

    function solveOnMainThread(challenge, onSuccess, onError) {
        try {
            var fn = new Function(SHA256_FN_SOURCE + "; return sha256Hex;");
            var sha256Hex = fn();
            var start = Date.now();
            var n = 0;
            var batchSize = 500;

            function step() {
                var end = Math.min(n + batchSize, challenge.maxNumber + 1);
                for (; n < end; n++) {
                    if (sha256Hex(challenge.salt + n) === challenge.challenge) {
                        onSuccess(n, Date.now() - start);
                        return;
                    }
                }
                if (n <= challenge.maxNumber) {
                    setTimeout(step, 0);
                } else {
                    onError(new Error("PoW solution not found"));
                }
            }

            setTimeout(step, 0);
        } catch (e) {
            onError(e);
        }
    }

    function solveChallenge(challenge, onSuccess, onError) {
        if (typeof Worker !== "undefined" && typeof Blob !== "undefined") {
            try {
                solveWithWorker(challenge, onSuccess, onError);
                return;
            } catch (e) {
                // Fallback when CSP blocks blob: workers
            }
        }
        solveOnMainThread(challenge, onSuccess, onError);
    }

    function initWidget(root) {
        if (root.getAttribute("data-pow-initialized") === "true") {
            return;
        }
        root.setAttribute("data-pow-initialized", "true");

        var challengeRaw = root.getAttribute("data-challenge");
        if (!challengeRaw) {
            return;
        }

        var challenge;
        try {
            challenge = JSON.parse(challengeRaw);
        } catch (e) {
            return;
        }

        var mode = (root.getAttribute("data-mode") || "AUTO").toUpperCase();
        var autoSubmit = root.getAttribute("data-auto-submit") === "true";

        var box = root.querySelector(".kc-pow-captcha-box");
        var input = root.querySelector(".kc-pow-captcha-input");
        var trigger = root.querySelector(".kc-pow-captcha-trigger");
        var label = root.querySelector(".kc-pow-captcha-label");
        var form = root.closest("form");

        var msgPrompt = root.getAttribute("data-msg-prompt") || "I am not a robot";
        var msgSolving = root.getAttribute("data-msg-solving") || "Verifying your browser...";
        var msgSolved = root.getAttribute("data-msg-solved") || "Verified";
        var msgError = root.getAttribute("data-msg-error") || "Verification failed. Please try again.";

        var submitButtons = [];
        if (form) {
            submitButtons = Array.prototype.slice.call(
                form.querySelectorAll('button[type="submit"], input[type="submit"]')
            );
            submitButtons.forEach(function (btn) {
                btn.disabled = true;
            });
        }

        function setState(state, text) {
            if (box) {
                box.setAttribute("data-state", state);
            }
            if (label && text) {
                label.textContent = text;
            }
            if (trigger) {
                if (state === "solving") {
                    trigger.disabled = true;
                    trigger.innerHTML = '<span class="kc-pow-captcha-spinner" aria-hidden="true"></span>';
                } else if (state === "solved") {
                    trigger.disabled = true;
                    trigger.innerHTML = '<span class="kc-pow-captcha-check" aria-hidden="true">&#10003;</span>';
                } else {
                    trigger.disabled = false;
                    trigger.innerHTML = "";
                }
            }
        }

        var solving = false;
        function startSolve() {
            if (solving || (input && input.value)) {
                return;
            }
            solving = true;
            setState("solving", msgSolving);

            solveChallenge(
                challenge,
                function (number, tookMs) {
                    solving = false;
                    var solution = {
                        algorithm: challenge.algorithm,
                        challenge: challenge.challenge,
                        salt: challenge.salt,
                        number: number,
                        maxNumber: challenge.maxNumber,
                        expiresAt: challenge.expiresAt,
                        signature: challenge.signature,
                        tookMs: tookMs
                    };
                    if (input) {
                        input.value = JSON.stringify(solution);
                    }
                    setState("solved", msgSolved);
                    submitButtons.forEach(function (btn) {
                        btn.disabled = false;
                    });
                    if (autoSubmit && form) {
                        form.submit();
                    }
                },
                function () {
                    solving = false;
                    setState("error", msgError);
                }
            );
        }

        if (trigger) {
            trigger.addEventListener("click", startSolve);
        }

        if (mode === "AUTO") {
            startSolve();
        } else {
            setState("idle", msgPrompt);
        }
    }

    function initAll() {
        var widgets = document.querySelectorAll(".kc-pow-captcha-widget");
        for (var i = 0; i < widgets.length; i++) {
            initWidget(widgets[i]);
        }
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", initAll);
    } else {
        initAll();
    }
})();
