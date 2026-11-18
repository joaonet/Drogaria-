# Painel de Gestão da Ouvidoria

## Requisitos

- Node.js 22.13 ou superior
- Um serviço SMTP para recuperação por e-mail e/ou uma conta Twilio para recuperação por SMS

## Instalação e primeira conta

1. Abra um terminal nesta pasta e instale as dependências:

   ```powershell
   npm.cmd install
   ```

2. Crie o arquivo local de configuração:

   ```powershell
   Copy-Item .env.example .env
   ```

3. Edite `.env` e preencha `INITIAL_MANAGER_USERNAME`, `INITIAL_MANAGER_PASSWORD` (mínimo de 12 caracteres) e ao menos um contato controlado pelo administrador (`INITIAL_MANAGER_EMAIL` e/ou `INITIAL_MANAGER_PHONE`). Para celular, inclua código do país, DDD e número. Essa conta inicial recebe o perfil de administradora e só é criada quando o banco ainda não contém gestores. Em bancos já existentes, a primeira conta é promovida a administradora se ainda não houver nenhuma. O arquivo `.env` e o banco de dados não devem ser compartilhados nem publicados.

4. Configure o canal que será usado:
   - **E-mail:** `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD` e `SMTP_FROM`.
   - **SMS:** `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN` e `TWILIO_FROM` ou `TWILIO_MESSAGING_SERVICE_SID`. O celular cadastrado deve incluir código do país e DDD.

5. Inicie o servidor e abra o endereço local:

   ```powershell
   npm.cmd start
   ```

   Acesse `http://localhost:3000/painel-gestao.html`. Não abra o arquivo HTML diretamente: login e recuperação dependem da API do servidor.

O painel aceita login com usuário, e-mail ou celular. Administradores autenticados podem criar contas de gestores informando o usuário e um contato; o novo gestor recebe nesse contato um link de uso único, válido por 15 minutos, para definir a própria senha. Não há cadastro público, e gestores não podem criar contas. A recuperação de senha usa o mesmo fluxo de link temporário. Respostas de solicitação não confirmam se uma conta existe. Tentativas são limitadas e as senhas são armazenadas com scrypt; sessões e tokens ficam no banco `data/auth.sqlite`.

Em produção, defina `NODE_ENV=production` e `APP_BASE_URL` para o endereço HTTPS público do painel. Use HTTPS no servidor/proxy e mantenha `.env` e `data/` fora da hospedagem de arquivos públicos. O envio por um canal sem credenciais configuradas apresentará erro explícito, sem alegar que a recuperação foi enviada.

## Acesso externo gratuito para teste

Para testar o servidor neste computador pela internet, é possível usar um [Cloudflare Quick Tunnel](https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/). Instale o `cloudflared` para Windows pelas [instruções oficiais](https://developers.cloudflare.com/tunnel/downloads/) e mantenha o computador ligado e conectado à internet.

1. Inicie o servidor local com `npm.cmd start`.
2. Em outro terminal, execute:

   ```powershell
   cloudflared tunnel --url http://localhost:3000
   ```

3. Copie o endereço HTTPS `https://...trycloudflare.com` mostrado pelo comando. No `.env`, configure `NODE_ENV=production` e `APP_BASE_URL` com esse endereço, sem uma barra no final.
4. Reinicie o servidor e mantenha os dois terminais abertos. O endereço do túnel muda quando o `cloudflared` é reiniciado; atualize `APP_BASE_URL` e reinicie o servidor nesse caso.

O túnel temporário é destinado a testes: não tem garantia de disponibilidade e qualquer pessoa com o endereço pode abrir o site. Não o use como hospedagem estável para clientes nem divulgue o link publicamente. O banco permanece neste computador. Convites e recuperação por e-mail/SMS só funcionarão depois da configuração de um provedor em `.env`.

## Limite atual dos dados da Ouvidoria

Este acréscimo autentica o acesso ao painel e implementa recuperação de senha. Os relatos e atualizações continuam no `localStorage` do navegador, como informado na própria tela; eles ainda não são armazenados nem sincronizados pelo novo banco do servidor.
