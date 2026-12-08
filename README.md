# Ouvidoria DrogaMárys

O site público é publicado pelo Netlify. A API Python e o banco SQLite rodam juntos no computador Windows do cliente; um Cloudflare Tunnel encaminha as chamadas para `http://localhost:3000`. O repositório não deve conter o arquivo `.env` nem o banco.

## Preparar o computador do cliente

Instale Python 3.10 ou superior e Git no computador que manterá a API e o banco. Clone o repositório do GitHub nessa máquina e abra um PowerShell na pasta clonada.

1. Crie o arquivo de configuração local:

   ```powershell
   Copy-Item .env.example .env
   ```

2. Edite `.env` com o domínio do site e os dados iniciais do administrador:

   ```dotenv
   PORT=3000
   NODE_ENV=production
   APP_BASE_URL=https://drogamarys.com.br
   CORS_ALLOWED_ORIGINS=https://drogamarys.com.br,https://www.drogamarys.com.br
   TRUST_CLOUDFLARE_IP_HEADER=true
   INITIAL_MANAGER_USERNAME=escolha_um_usuario
   INITIAL_MANAGER_EMAIL=email_do_administrador
   INITIAL_MANAGER_PASSWORD=defina_uma_senha_com_8_ou_mais_caracteres
   ```

   Use os endereços públicos reais do site em `APP_BASE_URL` e `CORS_ALLOWED_ORIGINS`. Se ainda estiver acessando o site pelo endereço `*.netlify.app`, inclua essa origem exata em `CORS_ALLOWED_ORIGINS` durante a configuração. Preencha um e-mail ou celular válido para a conta inicial. A senha deve ter pelo menos 8 caracteres. Não compartilhe nem envie `.env` ao Git.

3. Como o cliente começará com um banco vazio, **não copie** `data/auth.sqlite` do computador de desenvolvimento. Na primeira inicialização, o servidor cria o banco em `data/auth.sqlite` e a conta de administrador configurada no `.env`.
4. Inicie o servidor:

   ```powershell
   py -3 server.py
   ```

   Mantenha-o ativo. Para uso contínuo, configure o servidor e o `cloudflared` para iniciarem com o Windows.

## Configurar domínio e túnel

O Netlify publica somente os arquivos estáticos; não executa o servidor Python nem acessa diretamente o SQLite.

1. No Netlify, conecte o repositório e adicione `drogamarys.com.br` e `www.drogamarys.com.br` ao site. Configure no DNS os registros indicados pelo Netlify, preservando os registros de e-mail existentes.
2. A configuração do frontend em `assets/js/api-config.js` já aponta para `https://api.drogamarys.com.br`. Envie essa versão ao GitHub para o Netlify publicar a atualização.
3. No Cloudflare, mantenha a rota publicada `api.drogamarys.com.br` apontando para `http://localhost:3000`. Instale o conector do túnel no computador do cliente pelo painel do Cloudflare. O token de instalação é secreto: não o coloque no Git nem o compartilhe em mensagens.
4. Como o DNS está no Registro.br, crie lá um registro CNAME com nome `api` apontando para `<ID-DO-TÚNEL>.cfargotunnel.com`. Copie o ID do túnel nos detalhes do túnel no Cloudflare; não use o ID da réplica. Mantenha os demais registros DNS.
5. Na troca para o computador do cliente, pare o conector no computador de desenvolvimento antes de ativar o conector no cliente. Não deixe os dois conectores servindo bancos diferentes pelo mesmo túnel.

Teste `https://api.drogamarys.com.br/api/auth/session`. Uma resposta JSON de sessão encerrada (HTTP 401) indica que a API está acessível. Depois, teste o login e o envio de um relato pelo site.

O painel aceita login com usuário, e-mail ou celular. Novas senhas e redefinições precisam ter pelo menos 8 caracteres. A recuperação por e-mail/SMS requer configurar o canal correspondente no `.env`.

O computador do cliente, o servidor Python e o túnel precisam permanecer ligados e conectados; se ficarem indisponíveis, o site não poderá gravar ou consultar relatos. Faça cópias de segurança de `data/auth.sqlite`. Não exponha a porta 3000 diretamente no roteador.

## Testes

Execute os testes automatizados com:

```powershell
py -3 -m unittest -v
```

O servidor usa somente módulos incluídos no Python; não há dependências npm nem `pip` para instalar.
