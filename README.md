# Keycloak Native Proof-of-Work CAPTCHA

CAPTCHA nativo para **Keycloak 26.x** baseado em **Proof-of-Work (SHA-256)** (conceito ALTCHA / Anubis), **100% gratuito, sem API externa e sem dependências de terceiros**.

Em vez de imagens distorcidas, o Keycloak gera um desafio criptográfico assinado com `HMAC-SHA256` e proteção anti-replay (`SingleUseObjectProvider`). O navegador do usuário resolve o desafio em segundo plano (~100–250ms) usando um Web Worker com SHA-256 puro em JavaScript (funciona tanto em `https://` quanto em `http://`).

---

## 1. Build e Onde Fazer o Deploy da SPI

### 1.1. Gerar o JAR e instalar no repositório Maven local

```bash
mvn clean test package install
```

O artefato final é gerado em:

```text
target/keycloak-pow-captcha.jar
```

> O `mvn install` também disponibiliza `io.github.keycloak.captcha:keycloak-pow-captcha:1.0.0-SNAPSHOT` no seu `~/.m2/repository` para que outros projetos de SPI possam importar a interface `CaptchaProvider`.

### 1.2. Onde copiar o JAR no Keycloak 26 (Quarkus)

Copie `target/keycloak-pow-captcha.jar` para a pasta **`providers/`** da sua instalação do Keycloak e execute o `build`:

- **Linux / macOS:**
  ```bash
  cp target/keycloak-pow-captcha.jar $KEYCLOAK_HOME/providers/
  $KEYCLOAK_HOME/bin/kc.sh build
  $KEYCLOAK_HOME/bin/kc.sh start
  ```

- **Windows (PowerShell):**
  ```powershell
  Copy-Item .\target\keycloak-pow-captcha.jar "$env:KEYCLOAK_HOME\providers\"
  & "$env:KEYCLOAK_HOME\bin\kc.bat" build
  & "$env:KEYCLOAK_HOME\bin\kc.bat" start
  ```

- **Docker / Dockerfile:**
  ```dockerfile
  FROM quay.io/keycloak/keycloak:26.3.3 AS builder
  COPY target/keycloak-pow-captcha.jar /opt/keycloak/providers/
  RUN /opt/keycloak/bin/kc.sh build

  FROM quay.io/keycloak/keycloak:26.3.3
  COPY --from=builder /opt/keycloak/ /opt/keycloak/
  ENTRYPOINT ["/opt/keycloak/bin/kc.sh", "start"]
  ```

- **Docker Compose (modo dev):**
  ```yaml
  volumes:
    - ./target/keycloak-pow-captcha.jar:/opt/keycloak/providers/keycloak-pow-captcha.jar
  command: ["start-dev"]
  ```

### 1.3. Como confirmar que o deploy funcionou

No **Keycloak Admin Console**, acesse **Server Info -> Providers** (no menu superior direito / *Manage* -> *Providers*) e verifique se aparecem:

- SPI **`pow-captcha`** com o provider **`default`**
- SPI **`authenticator`** com **`pow-captcha-authenticator`** (*Proof-of-Work CAPTCHA (SHA-256)*)
- SPI **`form-action`** com **`pow-captcha-form-action`** (*Proof-of-Work CAPTCHA (Form Action)*)

### 1.4. Configuração em Cluster (Recomendado em Produção)

Se o Keycloak rodar com múltiplas réplicas, configure o mesmo segredo HMAC em todos os nós (via `keycloak.conf`, CLI ou variável de ambiente):

```bash
--spi-pow-captcha-default-hmac-secret=SEU_SEGREDO_FORTE_COM_32_OU_MAIS_CARACTERES
--spi-pow-captcha-default-max-number=50000
--spi-pow-captcha-default-ttl-seconds=300
--spi-pow-captcha-default-mode=AUTO
```

---

## 2. Como Chamar o CAPTCHA a Partir de Outra SPI

### 2.1. Dependência Maven no outro projeto de SPI

Como o `keycloak-pow-captcha.jar` já estará na pasta `providers/` do Keycloak, adicione-o no `pom.xml` do seu outro projeto com **`<scope>provided</scope>`** (para não duplicar classes dentro do outro JAR):

```xml
<dependency>
    <groupId>io.github.keycloak.captcha</groupId>
    <artifactId>keycloak-pow-captcha</artifactId>
    <version>1.0.0-SNAPSHOT</version>
    <scope>provided</scope>
</dependency>
```

---

### 2.2. Cenário A: Chamar a tela pronta (`pow-captcha.ftl`) de qualquer `Authenticator`

Qualquer `Authenticator` pode abrir a tela nativa do CAPTCHA com uma chamada:

```java
import io.github.keycloak.captcha.spi.CaptchaConfig;
import io.github.keycloak.captcha.spi.CaptchaMode;
import io.github.keycloak.captcha.spi.CaptchaProvider;
import io.github.keycloak.captcha.spi.CaptchaVerificationResult;
import jakarta.ws.rs.core.MultivaluedMap;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;

public class MeuOutroAuthenticator implements Authenticator {

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        CaptchaProvider captcha = context.getSession().getProvider(CaptchaProvider.class);

        CaptchaConfig config = CaptchaConfig.builder()
                .maxNumber(50_000)          // ~150-250ms no navegador
                .ttlSeconds(300)            // validade do desafio: 5 min
                .mode(CaptchaMode.AUTO)     // AUTO (invisível) ou CHECKBOX
                .autoSubmit(true)           // envia o form automaticamente ao resolver
                .build();

        // Renderiza a tela pow-captcha.ftl (disponível globalmente em qualquer tema)
        context.challenge(captcha.challengeResponse(context, config));
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        CaptchaProvider captcha = context.getSession().getProvider(CaptchaProvider.class);
        MultivaluedMap<String, String> formData = context.getHttpRequest().getDecodedFormParameters();

        CaptchaVerificationResult result = captcha.verifyFromForm(formData);
        if (result.isValid()) {
            // CAPTCHA válido! Prossiga com a lógica do seu Authenticator
            context.success();
            return;
        }

        // Falhou ou expirou: reexibe a tela com mensagem de erro traduzida
        context.failureChallenge(
                AuthenticationFlowError.INVALID_CREDENTIALS,
                captcha.challengeResponse(context, CaptchaConfig.defaults(), "powCaptchaInvalidError")
        );
    }

    // ... requiresUser(), configuredFor(), setRequiredActions(), close()
}
```

---

### 2.3. Cenário B: Embutir o CAPTCHA dentro de uma tela FTL própria

Se o seu `Authenticator` ou `FormAction` já tem um template `.ftl` próprio (ex: `meu-login.ftl`) e você quer incluir o widget nele:

1. **No Java**, antes de chamar `form.createForm("meu-login.ftl")`:

```java
CaptchaProvider captcha = context.getSession().getProvider(CaptchaProvider.class);

// autoSubmit(false) faz o widget apenas habilitar o botão submit do seu formulário ao resolver
captcha.prepareForm(form, CaptchaConfig.builder()
        .maxNumber(50_000)
        .mode(CaptchaMode.AUTO)
        .autoSubmit(false)
        .build());

return form.createForm("meu-login.ftl");
```

2. **No seu template `.ftl`**, importe a macro global `pow-captcha-widget.ftl`:

```ftl
<#import "pow-captcha-widget.ftl" as captcha>

<form action="${url.loginAction}" method="post">
    <!-- Seus campos de usuário, senha, etc. -->

    <@captcha.widget />

    <button type="submit">Continuar</button>
</form>
```

3. **No `action()` / `validate()`**, valide o campo submetido:

```java
CaptchaProvider captcha = context.getSession().getProvider(CaptchaProvider.class);
CaptchaVerificationResult result = captcha.verifyFromForm(
        context.getHttpRequest().getDecodedFormParameters()
);

if (!result.isValid()) {
    // Tratar erro: result.getFailureReason() / result.getMessage()
}
```

---

### 2.4. Cenário C: Uso programático em `RealmResourceProvider` (endpoint REST) ou outra SPI

```java
CaptchaProvider captcha = session.getProvider(CaptchaProvider.class);

// 1. Endpoint GET para gerar um desafio JSON ao frontend
PowChallenge challenge = captcha.createChallenge(CaptchaConfig.defaults());
String jsonParaFrontend = challenge.toJson();

// 2. Endpoint POST para validar o payload JSON enviado pelo cliente
CaptchaVerificationResult result = captcha.verify(payloadJsonRecebido);
if (result.isValid()) {
    // OK! result.getClientSolveTimeMs() informa quanto tempo o navegador levou
} else {
    // Motivos possíveis: MISSING_PAYLOAD, INVALID_FORMAT, EXPIRED,
    // INVALID_SIGNATURE, ALREADY_USED, OUT_OF_RANGE, HASH_MISMATCH
}
```

---

## 3. Uso Direto pelo Fluxo no Admin Console (Sem Importar Nada em Outra SPI)

Esta é a forma mais simples e desacoplada: **você não precisa adicionar nenhuma dependência no `pom.xml` e nem alterar uma linha de código** nas suas outras SPIs. O próprio motor de fluxos do Keycloak chama o CAPTCHA antes do seu Authenticator.

### 3.1. Protegendo qualquer Authenticator no fluxo de Login (ex: `Browser` ou fluxo customizado)

1. Garanta que os JARs estejam na pasta `providers/` do Keycloak (ex: `keycloak-pow-captcha.jar` + o JAR do seu Authenticator).
2. No **Keycloak Admin Console**, acesse **Authentication -> Flows**.
3. Abra o fluxo desejado (ou duplique o fluxo `Browser`).
4. Clique em **Add execution** e adicione **`Proof-of-Work CAPTCHA (SHA-256)`**.
5. Marque-o como **Required** e arraste-o para **antes** do seu Authenticator (ou antes do *Username Password Form*):
   ```text
   1. Proof-of-Work CAPTCHA (SHA-256)   [Required]
   2. Seu Authenticator / LDAP / Forms   [Required]
   ```
6. *(Opcional)* Clique no ícone de engrenagem (**Config**) do **`Proof-of-Work CAPTCHA (SHA-256)`** para ajustar:
   - **PoW Difficulty (`maxNumber`)**: padrão `50000` (~100–250ms no navegador). Aumente para `250000`–`500000` se quiser mais proteção contra bots.
   - **Challenge TTL (seconds)**: tempo de validade do desafio (padrão `300`).
   - **Verification Mode**:
     - `AUTO`: resolve em segundo plano automaticamente ao abrir a página (invisível).
     - `CHECKBOX`: exibe a caixa *"Não sou um robô"* aguardando o clique do usuário.
   - **Auto-submit on solve**: `true` avança automaticamente após resolver; `false` aguarda o clique em *Continuar*.

> Com isso, qualquer tentativa sem Proof-of-Work válido é barrada antes mesmo de o Keycloak executar o seu Authenticator (ou consultar LDAP/banco de dados).

### 3.2. Protegendo o fluxo de Registro (`Registration`)

1. Em **Authentication -> Flows -> Registration**, dentro de **Registration Form**, clique em **Add execution**.
2. Adicione **`Proof-of-Work CAPTCHA (Form Action)`** e marque como **Required**.
