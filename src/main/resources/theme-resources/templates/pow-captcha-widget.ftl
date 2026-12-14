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
         data-challenge="${challengeJson}"
         data-mode="${mode}"
         data-auto-submit="${autoSubmit?c}"
         data-msg-prompt="${msg('powCaptchaCheckboxLabel')}"
         data-msg-solving="${msg('powCaptchaSolving')}"
         data-msg-solved="${msg('powCaptchaSolved')}"
         data-msg-error="${msg('powCaptchaError')}">

        <input type="hidden"
               class="kc-pow-captcha-input"
               name="${fieldName}"
               value="" />

        <div class="kc-pow-captcha-box" data-state="idle">
            <div class="kc-pow-captcha-left">
                <button type="button"
                        class="kc-pow-captcha-trigger"
                        aria-label="${msg('powCaptchaCheckboxLabel')}"></button>
                <span class="kc-pow-captcha-label">${msg("powCaptchaSolving")}</span>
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
