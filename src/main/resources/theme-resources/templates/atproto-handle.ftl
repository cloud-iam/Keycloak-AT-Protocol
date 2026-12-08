<#-- "Enter your handle" page of the AT Protocol identity provider. Override it in a custom login theme if needed. -->
<#import "template.ftl" as layout>
<@layout.registrationLayout displayMessage=true displayInfo=true; section>
    <#if section = "header">
        ${msg("atprotoHandleTitle", atprotoProviderName)}
    <#elseif section = "form">
        <form id="kc-atproto-handle-form" class="${properties.kcFormClass!}" action="${atprotoAction}" method="post">
            <div class="${properties.kcFormGroupClass!}">
                <label for="handle" class="${properties.kcLabelClass!}">${msg("atprotoHandleLabel")}</label>
                <input id="handle" name="handle" type="text" class="${properties.kcInputClass!}"
                       value="${atprotoHandle}" placeholder="${msg("atprotoHandlePlaceholder")}"
                       autocomplete="username" autocapitalize="none" spellcheck="false" autofocus required
                       aria-invalid="<#if message?has_content && message.type = 'error'>true<#else>false</#if>"
                       aria-describedby="atproto-handle-help"/>
                <div id="atproto-handle-help" class="${properties.kcInputHelperTextBeforeClass!}">${msg("atprotoHandleHelp")}</div>
            </div>
            <input type="hidden" name="state" value="${atprotoState}"/>
            <div id="kc-form-buttons" class="${properties.kcFormGroupClass!}">
                <input class="${properties.kcButtonClass!} ${properties.kcButtonPrimaryClass!} ${properties.kcButtonBlockClass!} ${properties.kcButtonLargeClass!}"
                       type="submit" value="${msg("doContinue")}"/>
            </div>
        </form>
    <#elseif section = "info">
        <a id="atproto-back" href="${url.loginRestartFlowUrl}">${msg("atprotoBackToLogin")}</a>
    </#if>
</@layout.registrationLayout>
