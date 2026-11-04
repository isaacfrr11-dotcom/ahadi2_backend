// server.js

// ============================================================
// 1. Variáveis de ambiente e imports
// ============================================================
require('dotenv').config();

const express = require('express');
const cors = require('cors');
const { Pool } = require('pg');
const bcrypt = require('bcrypt');

const app = express();
const PORT = process.env.PORT || 3000;
const SALT_ROUNDS = parseInt(process.env.BCRYPT_SALT_ROUNDS, 10) || 10;

// ============================================================
// 2. Validação das variáveis de ambiente obrigatórias
// ============================================================
const requiredEnvVars = [
    'PG_USER',
    'PG_HOST',
    'PG_DATABASE',
    'PG_PASSWORD',
    'PG_PORT',
];

const missingVars = requiredEnvVars.filter(v => !process.env[v]);
if (missingVars.length > 0) {
    console.error('❌ Variáveis de ambiente faltando:', missingVars.join(', '));
    console.error('   Configure-as no painel do Render (Environment) e faça novo deploy.');
    process.exit(1);
}

// ============================================================
// 3. Pool de conexão PostgreSQL
// ============================================================
const pool = new Pool({
    user: process.env.PG_USER,
    host: process.env.PG_HOST,
    database: process.env.PG_DATABASE,
    password: process.env.PG_PASSWORD,
    port: parseInt(process.env.PG_PORT, 10),
    ssl: { rejectUnauthorized: false }, // obrigatório no Render / Neon / Supabase
    max: 10,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 10000,
});

pool.on('error', (err) => {
    console.error('❌ Erro inesperado no pool do PostgreSQL:', err.message);
});

// ============================================================
// 4. Middlewares globais
// ============================================================
app.set('trust proxy', 1); // Render fica atrás de proxy
app.use(express.json({ limit: '100kb' }));

// CORS: usa CORS_ORIGINS (separado por vírgula) se definido.
// Senão, libera tudo (útil pra testar). Em produção, defina CORS_ORIGINS.
const rawOrigins = (process.env.CORS_ORIGINS || '').trim();
const allowedOrigins = rawOrigins
    ? rawOrigins.split(',').map(o => o.trim()).filter(Boolean)
    : null;

const corsOptions = {
    origin: (origin, callback) => {
        // Requisições sem Origin (curl, Postman, health checks) são permitidas
        if (!origin) return callback(null, true);

        // Se CORS_ORIGINS não estiver definido, libera tudo (modo dev)
        if (!allowedOrigins) return callback(null, true);

        if (allowedOrigins.includes(origin)) {
            return callback(null, true);
        }
        return callback(new Error(`Bloqueado pelo CORS: ${origin}`));
    },
    methods: 'GET,HEAD,PUT,PATCH,POST,DELETE,OPTIONS',
    credentials: true,
    allowedHeaders: ['Content-Type', 'Authorization'],
};

app.use(cors(corsOptions));
app.options('*', cors(corsOptions)); // responde preflight OPTIONS

// ============================================================
// 5. Rotas de teste / health
// ============================================================
app.get('/', (req, res) => {
    res.send('Servidor Ahadi Backend está funcionando!');
});

// Health check: confirma que o banco responde
app.get('/api/health', async (req, res) => {
    try {
        const r = await pool.query('SELECT 1 AS ok, NOW() AS agora');
        res.json({
            ok: true,
            db: r.rows[0],
            env: {
                node: process.version,
                port: PORT,
                corsOrigins: allowedOrigins || '(aberto)',
            },
        });
    } catch (e) {
        console.error('❌ Health check falhou:', e.message);
        res.status(500).json({ ok: false, error: e.message });
    }
});

// ============================================================
// 6. ROTA: Criar conta
// ============================================================
app.post('/api/criar-conta', async (req, res) => {
    const { nome, email, usuario, senha } = req.body || {};

    if (!nome || !email || !usuario || !senha) {
        return res.status(400).json({
            success: false,
            message: 'Todos os campos são obrigatórios.',
        });
    }

    if (senha.length < 6) {
        return res.status(400).json({
            success: false,
            message: 'A senha deve ter pelo menos 6 caracteres.',
        });
    }

    try {
        const senhaHash = await bcrypt.hash(senha, SALT_ROUNDS);

        const query = `
            INSERT INTO usuarios (nome, email, usuario, senha_hash)
            VALUES ($1, $2, $3, $4)
            RETURNING id, nome, email, usuario;
        `;
        const values = [nome.trim(), email.trim().toLowerCase(), usuario.trim(), senhaHash];

        const result = await pool.query(query, values);

        return res.status(201).json({
            success: true,
            message: 'Conta criada com sucesso!',
            usuario: result.rows[0],
        });
    } catch (error) {
        console.error('❌ Erro no cadastro:', {
            code: error.code,
            message: error.message,
        });

        // 23505 = unique_violation (email ou usuario duplicado)
        if (error.code === '23505') {
            return res.status(409).json({
                success: false,
                message: 'Email ou Nome de Usuário já cadastrado.',
            });
        }

        // 42P01 = relation does not exist (tabela não criada)
        if (error.code === '42P01') {
            return res.status(500).json({
                success: false,
                message: 'Tabela "usuarios" não existe no banco. Rode o script SQL de criação.',
            });
        }

        return res.status(500).json({
            success: false,
            message: 'Erro interno do servidor ao tentar cadastrar.',
        });
    }
});

// ============================================================
// 7. ROTA: Login
// ============================================================
app.post('/api/login', async (req, res) => {
    const { usuarioOuEmail, senha } = req.body || {};

    if (!usuarioOuEmail || !senha) {
        return res.status(400).json({
            success: false,
            message: 'Preencha o usuário/email e a senha.',
        });
    }

    try {
        const query = `
            SELECT id, nome, usuario, email, senha_hash
            FROM usuarios
            WHERE usuario = $1 OR email = $1
            LIMIT 1;
        `;
        const result = await pool.query(query, [usuarioOuEmail.trim()]);
        const usuarioEncontrado = result.rows[0];

        if (!usuarioEncontrado) {
            return res.status(401).json({
                success: false,
                message: 'Usuário ou senha incorretos.',
            });
        }

        const senhaCorreta = await bcrypt.compare(senha, usuarioEncontrado.senha_hash);

        if (!senhaCorreta) {
            return res.status(401).json({
                success: false,
                message: 'Usuário ou senha incorretos.',
            });
        }

        // Remove o hash da resposta
        const { senha_hash, ...dadosUsuario } = usuarioEncontrado;

        return res.status(200).json({
            success: true,
            message: 'Login bem-sucedido!',
            usuario: dadosUsuario,
        });
    } catch (error) {
        console.error('❌ Erro no login:', {
            code: error.code,
            message: error.message,
        });

        if (error.code === '42P01') {
            return res.status(500).json({
                success: false,
                message: 'Tabela "usuarios" não existe no banco. Rode o script SQL de criação.',
            });
        }

        return res.status(500).json({
            success: false,
            message: 'Erro interno do servidor durante o login.',
        });
    }
});

// ============================================================
// 8. Handler global de erros (inclui erros de CORS)
// ============================================================
app.use((err, req, res, next) => {
    if (err.message && err.message.startsWith('Bloqueado pelo CORS')) {
        console.error('❌ CORS:', err.message);
        return res.status(403).json({
            success: false,
            message: 'Origem não autorizada pelo CORS.',
        });
    }
    console.error('❌ Erro não tratado:', err);
    res.status(500).json({ success: false, message: 'Erro interno.' });
});

// ============================================================
// 9. Start + graceful shutdown
// ============================================================
const server = app.listen(PORT, () => {
    console.log(`✅ Servidor Ahadi rodando na porta ${PORT}`);
    console.log(`   CORS permitido para: ${allowedOrigins ? allowedOrigins.join(', ') : 'todas as origens (dev)'}`);
    console.log(`   Health check: /api/health`);
});

const shutdown = async (signal) => {
    console.log(`\n⏹️  Recebido ${signal}. Encerrando...`);
    server.close(async () => {
        try {
            await pool.end();
            console.log('✅ Pool do PostgreSQL encerrado.');
            process.exit(0);
        } catch (e) {
            console.error('❌ Erro ao fechar pool:', e.message);
            process.exit(1);
        }
    });
};

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));

// ============================================================
// 10. Script SQL de criação (cole no painel do seu banco)
// ============================================================
/*
CREATE TABLE IF NOT EXISTS usuarios (
    id SERIAL PRIMARY KEY,
    nome VARCHAR(120) NOT NULL,
    email VARCHAR(160) UNIQUE NOT NULL,
    usuario VARCHAR(60) UNIQUE NOT NULL,
    senha_hash TEXT NOT NULL,
    criado_em TIMESTAMP DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_usuarios_email   ON usuarios (email);
CREATE INDEX IF NOT EXISTS idx_usuarios_usuario ON usuarios (usuario);
*/
