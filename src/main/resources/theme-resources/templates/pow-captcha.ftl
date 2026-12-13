<#import "template.ftl" as layout>
<#import "pow-captcha-widget.ftl" as captcha>

<@layout.registrationLayout displayMessage=true; section>
    <#if section = "header">
        ${msg("powCaptchaTitle")}
    <#elseif section = "form">
        <div id="kc-pow-captcha-container">
            <p class="instruction">${msg("powCaptchaSubtitle")}</p>

            <form id="kc-pow-captcha-form"
                  class="${properties.kcFormClass!}"
                  action="${url.loginAction}"
                  method="post">

                <@captcha.widget
                    challengeJson=powCaptchaChallengeJson!""
                    mode=powCaptchaMode!"AUTO"
                    autoSubmit=powCaptchaAutoSubmit!true
                    fieldName=powCaptchaFieldName!"pow_captcha_payload" />

                <div id="kc-form-buttons" class="${properties.kcFormButtonsClass!}">
                    <input class="${properties.kcButtonClass!} ${properties.kcButtonPrimaryClass!} ${properties.kcButtonBlockClass!} ${properties.kcButtonLargeClass!}"
                           id="kc-pow-captcha-submit"
                           type="submit"
                           value="${msg('powCaptchaContinue')}" />
                </div>
            </form>
        </div>
    </#if>
</@layout.registrationLayout>
