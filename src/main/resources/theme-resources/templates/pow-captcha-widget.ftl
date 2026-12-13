<#--
  Embeddable Proof-of-Work CAPTCHA widget macro.
  Can be imported into ANY Keycloak FTL template:
    <#import "pow-captcha-widget.ftl" as captcha>
    <@captcha.widget />
-->
<#macro widget
    challengeJson=powCaptchaChallengeJson!""
    mode=powCaptchaMode!"AUTO"
    autoSubmit=powCaptchaAutoSubmit!false
    fieldName=powCaptchaFieldName!"pow_captcha_payload">

    <link rel="stylesheet" href="${url.resourcesPath}/css/pow-captcha.css" />

    <div class="kc-pow-captcha-widget"
         data-challenge="${challengeJson?html}"
         data-mode="${mode?html}"
         data-auto-submit="${autoSubmit?c}"
         data-msg-prompt="${msg('powCaptchaCheckboxLabel')?html}"
         data-msg-solving="${msg('powCaptchaSolving')?html}"
         data-msg-solved="${msg('powCaptchaSolved')?html}"
         data-msg-error="${msg('powCaptchaError')?html}">

        <input type="hidden"
               class="kc-pow-captcha-input"
               name="${fieldName?html}"
               value="" />

        <div class="kc-pow-captcha-box" data-state="idle">
            <div class="kc-pow-captcha-left">
                <button type="button"
                        class="kc-pow-captcha-trigger"
                        aria-label="${msg('powCaptchaCheckboxLabel')?html}"></button>
                <span class="kc-pow-captcha-label">${msg("powCaptchaSolving")}</span>
            </div>
            <div class="kc-pow-captcha-meta">
                <span>${msg("powCaptchaProtectedBy")}</span>
            </div>
        </div>

        <noscript>
            <div class="kc-pow-captcha-noscript">
                ${msg("powCaptchaNoScript")}
            </div>
        </noscript>
    </div>

    <script src="${url.resourcesPath}/js/pow-captcha.js" defer></script>
</#macro>
