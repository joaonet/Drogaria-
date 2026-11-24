# Ouvidoria DrogaMarys

Site estático publicado no Netlify e API Python executada no computador local. A API e o banco SQLite ficam nesta máquina; um Cloudflare Tunnel HTTPS encaminha as chamadas do site até o servidor local.

## Requisitos

- Python 3.10 ou superior (somente biblioteca padrão; não é necessário instalar pacotes).
- `cloudflared` para disponibilizar a API pela internet.
- SMTP e/ou Twilio apenas se quiser oferecer recuperação de senha por e-mail ou SMS.

## Primeira execução local

1. Abra um terminal nesta pasta e crie a configuração:

   ```powershell
   Copy-Item .env.example .env
   ```

2. Edite `.env` e preencha `INITIAL_MANAGER_USERNAME`, `INITIAL_MANAGER_PASSWORD` (mínimo de 8 caracteres) e ao menos um contato controlado pelo administrador (`INITIAL_MANAGER_EMAIL` e/ou `INITIAL_MANAGER_PHONE`). Essa conta recebe o perfil de administradora e só é criada quando o banco ainda não contém gestores. O arquivo `.env` e o banco de dados não devem ser compartilhados nem publicados.

3. Inicie o servidor:

   ```powershell
   py -3 server.py
   ```

4. Acesse `http://localhost:3000/painel-gestao.html`. Não abra os arquivos HTML diretamente.

O SQLite existente em `data/auth.sqlite` é mantido e reutilizado; as tabelas necessárias são atualizadas na inicialização. Relatos, anexos, gestores, sessões e tokens de recuperação continuam no banco local. O site público retorna somente o status do protocolo, sem dados pessoais ou o conteúdo do relato.

O painel aceita login com usuário, e-mail ou celular. Senhas iniciais, novas senhas, alterações de senha e redefinições precisam ter pelo menos 8 caracteres. Administradores podem atualizar o próprio usuário e senha na seção “Minha conta”, confirmando a senha atual. Também podem criar gestores com senha temporária (mínimo de 8 caracteres); no primeiro acesso, cada gestor precisa definir uma senha pessoal com pelo menos 8 caracteres. A recuperação por e-mail/SMS requer configurar o canal correspondente no `.env`.

## Publicar o site no Netlify e manter a API local

O Netlify publica os arquivos estáticos (a regra em `_redirects` serve `drogaria.html` na rota `/`), mas não executa o servidor Python nem consegue acessar diretamente o SQLite deste computador. Para conectar o site hospedado à API local:

1. Configure um [Cloudflare Tunnel nomeado](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/) com um hostname HTTPS estável apontado para `http://localhost:3000`; consulte também as [instruções do cloudflared para Windows](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/). Mantenha o computador ligado e conectado. Não exponha a porta diretamente no roteador e não use Quick Tunnel para produção, pois o endereço temporário muda.
2. Edite `assets/js/api-config.js` no código que será publicado no Netlify e informe o hostname do túnel:

   ```js
   window.API_BASE_URL = 'https://api.seudominio.com';
   ```

3. No `.env` da máquina que executa o servidor, configure os endereços reais do site e do túnel:

   ```dotenv
   NODE_ENV=production
   APP_BASE_URL=https://seudominio.com
   CORS_ALLOWED_ORIGINS=https://seudominio.com,https://www.seudominio.com
   TRUST_CLOUDFLARE_IP_HEADER=true
   ```

   `APP_BASE_URL` deve ser o endereço do site no Netlify/domínio próprio (também usado nos links de recuperação). `CORS_ALLOWED_ORIGINS` deve conter apenas as origens exatas do site, separadas por vírgula e sem caminhos ou barra final. Inclua somente as variantes que realmente usa. Não use `*`.
4. Publique o site no Netlify, inicie o servidor com `py -3 server.py` e configure o túnel para iniciar junto com o computador.

Para evitar bloqueios de cookies de terceiros nos navegadores, prefira usar um domínio próprio no Netlify e um hostname da API sob o mesmo domínio registrado (por exemplo, site `seudominio.com` e API `api.seudominio.com`). O backend aceita chamadas cross-origin somente das origens autorizadas e usa cookies de sessão `HttpOnly`, `Secure` e `SameSite=None` em produção.

O endereço do túnel é público: mantenha o computador e o sistema operacional atualizados, use senhas fortes, proteja `.env` e o banco, e faça cópias de segurança de `data/auth.sqlite`. Se a máquina, a energia ou a conexão ficarem indisponíveis, o site publicado não conseguirá gravar ou consultar relatos. Dados antigos mantidos somente no `localStorage` ou no IndexedDB dos navegadores não são migrados automaticamente.

## Testes

Execute os testes automatizados com:

```powershell
py -3 -m unittest -v
```

O servidor usa somente módulos incluídos no Python; não há dependências npm nem `pip` para instalar.
