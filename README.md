# Painel de Gestão da Ouvidoria

## Requisitos

- Node.js 22.13 ou superior
- SMTP e/ou Twilio apenas se quiser oferecer recuperação de senha por e-mail ou SMS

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

4. Opcionalmente, configure o canal de recuperação de senha:
   - **E-mail:** `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD` e `SMTP_FROM`.
   - **SMS:** `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN` e `TWILIO_FROM` ou `TWILIO_MESSAGING_SERVICE_SID`. O celular cadastrado deve incluir código do país e DDD.

5. Inicie o servidor e abra o endereço local:

   ```powershell
   npm.cmd start
   ```

   Acesse `http://localhost:3000/painel-gestao.html`. Não abra o arquivo HTML diretamente: login e recuperação dependem da API do servidor.

O painel aceita login com usuário, e-mail ou celular. Administradores autenticados podem criar gestores informando usuário, contato e senha temporária (mínimo de 8 caracteres; por exemplo, `Mudar@123`). A mesma senha temporária pode ser reutilizada, mas isso é menos seguro; entregue-a diretamente ao gestor. No primeiro acesso, ele precisa substituí-la por uma senha pessoal com pelo menos 12 caracteres. Não é necessário enviar e-mail ou SMS para criar a conta. Não há cadastro público, e gestores não podem criar contas. A opção “Esqueci minha senha” continua usando link temporário por e-mail ou SMS e requer a configuração do canal correspondente. Tentativas são limitadas e as senhas são armazenadas com scrypt; sessões e tokens ficam no banco `data/auth.sqlite`.

Os relatos, anexos e atualizações são armazenados no SQLite do servidor (`data/auth.sqlite`), enquanto a consulta pública do protocolo retorna apenas status, unidade, data e atualização. Proteja o computador e faça cópias de segurança do banco. Dados que estavam no `localStorage` ou no IndexedDB de navegadores antes desta alteração não são migrados automaticamente.

## Acesso público mantendo o servidor neste computador

O próprio servidor Node entrega o site público, o painel e a API pela mesma origem. O Git guarda o código, e o Netlify pode publicar uma cópia estática, mas essa cópia não executa `server.js` nem acessa o SQLite local. Para esta arquitetura, os visitantes devem acessar o endereço do túnel apontado para este servidor, não a cópia estática do Netlify.

Para um teste rápido, um [Cloudflare Quick Tunnel](https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/) pode expor temporariamente `http://localhost:3000`. Instale o `cloudflared` para Windows pelas [instruções oficiais](https://developers.cloudflare.com/tunnel/downloads/), inicie `npm.cmd start` e, em outro terminal, execute:

   ```powershell
   cloudflared tunnel --url http://localhost:3000
   ```

Esse endereço temporário muda e não é indicado para clientes. Para uso público contínuo, configure um Cloudflare Tunnel nomeado com domínio estável e inicialização automática no Windows. No `.env`, configure `NODE_ENV=production`, `APP_BASE_URL` com o endereço HTTPS estável (sem barra final) e `TRUST_CLOUDFLARE_IP_HEADER=true`. Aponte o túnel para `http://localhost:3000`, mantenha o computador ligado e conectado, e não abra a porta do servidor diretamente no roteador. Siga a documentação oficial do Cloudflare para configurar o túnel e sua inicialização automática.

Essa configuração mantém o banco neste computador, então quedas de energia, internet ou do equipamento deixam o site indisponível. O servidor usa HTTPS público por meio do túnel; mantenha o sistema operacional, Node.js e `cloudflared` atualizados. A recuperação de senha por e-mail/SMS só funcionará depois da configuração de um provedor em `.env`.

Relatos podem conter informações pessoais ou sensíveis. Restrinja o acesso às contas do painel e aos arquivos de banco e backup. O banco local não é criptografado automaticamente.
