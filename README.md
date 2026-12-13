# Sistema de Gestão de Obras — Full-Stack (Node.js + MySQL + Login)

## Estrutura de Pastas
```text
gestao-obras/
├── .env                  # Suas credenciais reais (criado a partir do .env.example)
├── .env.example          # Modelo de variáveis de ambiente
├── .gitignore            # Ignora node_modules e .env no Git
├── package.json          # Dependências do projeto (express, mysql2, dotenv, cors)
├── schema.sql            # Script SQL completo (tabelas de obras, medições, usuários e alertas)
├── db.js                 # Pool de conexão MySQL
├── server.js             # Servidor Express + API REST + Autenticação + RBAC
└── public/
    └── index.html        # Interface Web (Login, Auto-cadastro, Dashboard e Cadastros)
```

## Acesso Inicial
- **E-mail Administrador:** `admin@gestaoobras.com.br` (ou definido em `ADMIN_EMAIL` no `.env`)
- **Senha Inicial:** `Admin@2026` (ou definido em `ADMIN_SENHA` no `.env`)
- **Supervisores:** Podem criar o próprio acesso livremente na aba `Criar Acesso (Supervisor)` na tela inicial.
