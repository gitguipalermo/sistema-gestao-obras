const express = require('express');
const cors = require('cors');
const path = require('path');
const crypto = require('crypto');
require('dotenv').config();

const pool = require('./db');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'chave_padrao_segura_alterar_em_producao';

app.use(cors());
app.use(express.json({ limit: '5mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// ==================== SEGURANÇA: HASH (SCRYPT) E TOKENS HMAC ====================
function hashSenha(senha) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(senha, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verificarSenha(senha, armazenado) {
  if (!armazenado || !armazenado.includes(':')) return false;
  const [salt, hashOriginal] = armazenado.split(':');
  const hashTeste = crypto.scryptSync(senha, salt, 64).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(hashOriginal, 'hex'), Buffer.from(hashTeste, 'hex'));
}

function gerarToken(usuario, horasValidade = 12, tipo = 'sessao') {
  const payload = {
    id: usuario.id,
    nome: usuario.nome,
    email: usuario.email,
    perfil: usuario.perfil,
    tipo,
    exp: Date.now() + (horasValidade * 60 * 60 * 1000)
  };
  const b64 = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', JWT_SECRET).update(b64).digest('base64url');
  return `${b64}.${sig}`;
}

function validarToken(token, tipoEsperado = 'sessao') {
  if (!token || !token.includes('.')) return null;
  const [b64, sig] = token.split('.');
  const expectedSig = crypto.createHmac('sha256', JWT_SECRET).update(b64).digest('base64url');
  if (sig !== expectedSig) return null;
  const payload = JSON.parse(Buffer.from(b64, 'base64url').toString('utf8'));
  if (!payload.exp || Date.now() > payload.exp) return null;
  if (tipoEsperado && payload.tipo !== tipoEsperado) return null;
  return payload;
}

// Cria o administrador inicial caso não exista nenhum administrador cadastrado
async function garantirAdminInicial() {
  try {
    const [rows] = await pool.query("SELECT COUNT(*) AS total FROM usuarios WHERE perfil = 'administrador'");
    if (rows[0].total === 0) {
      const nome = process.env.ADMIN_NOME || 'Administrador Geral';
      const email = process.env.ADMIN_EMAIL || 'admin@gestaoobras.com.br';
      const senha = process.env.ADMIN_SENHA || 'Admin@2026';
      await pool.query(
        'INSERT INTO usuarios (nome, email, senha_hash, perfil, ativo) VALUES (?, ?, ?, ?, 1)',
        [nome, email.toLowerCase(), hashSenha(senha), 'administrador']
      );
      console.log(`Administrador inicial criado: ${email}`);
    }
  } catch (err) {
    console.warn('Aviso ao verificar administrador inicial:', err.message);
  }
}

// ==================== MIDDLEWARES DE CONTROLE DE ACESSO ====================
function autenticar(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
  const user = validarToken(token, 'sessao');
  if (!user) {
    return res.status(401).json({ error: 'Sessão inválida ou expirada. Faça login novamente.' });
  }
  req.user = user;
  next();
}

function exigirSupervisor(req, res, next) {
  if (!req.user || req.user.perfil !== 'supervisor') {
    return res.status(403).json({
      error: 'Ação permitida apenas para Supervisores. Como Administrador, você pode apenas visualizar os dados e solicitar atualizações por inconsistência.'
    });
  }
  next();
}

function exigirAdministrador(req, res, next) {
  if (!req.user || req.user.perfil !== 'administrador') {
    return res.status(403).json({
      error: 'Ação permitida apenas para Administradores.'
    });
  }
  next();
}

// ==================== ROTAS PÚBLICAS: LOGIN, AUTO-CADASTRO E RECUPERAÇÃO DE SENHA ====================
app.get('/api/auth/config-publica', (req, res) => {
  res.json({
    exigeCodigoConvite: Boolean(process.env.CODIGO_CONVITE_SUPERVISOR && process.env.CODIGO_CONVITE_SUPERVISOR.trim())
  });
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, senha } = req.body;
    if (!email || !senha) return res.status(400).json({ error: 'Informe e-mail e senha.' });

    const [rows] = await pool.query('SELECT * FROM usuarios WHERE email = ? LIMIT 1', [email.trim().toLowerCase()]);
    if (rows.length === 0) return res.status(401).json({ error: 'E-mail ou senha inválidos.' });

    const u = rows[0];
    if (!u.ativo) return res.status(403).json({ error: 'Este acesso está bloqueado. Contate o administrador.' });
    if (!verificarSenha(senha, u.senha_hash)) return res.status(401).json({ error: 'E-mail ou senha inválidos.' });

    const token = gerarToken(u, 12, 'sessao');
    res.json({
      token,
      usuario: { id: String(u.id), nome: u.nome, email: u.email, perfil: u.perfil }
    });
  } catch (err) {
    res.status(500).json({ error: 'Erro interno ao autenticar.', details: err.message });
  }
});

// Auto-cadastro aberto para Supervisores
app.post('/api/auth/registrar-supervisor', async (req, res) => {
  try {
    const { nome, email, senha, codigoConvite } = req.body;
    if (!nome || !email || !senha || senha.length < 6) {
      return res.status(400).json({ error: 'Preencha nome completo, e-mail válido e senha com no mínimo 6 caracteres.' });
    }

    const conviteConfigurado = (process.env.CODIGO_CONVITE_SUPERVISOR || '').trim();
    if (conviteConfigurado && codigoConvite !== conviteConfigurado) {
      return res.status(403).json({ error: 'Código de autorização inválido para cadastro de Supervisor.' });
    }

    const [result] = await pool.query(
      'INSERT INTO usuarios (nome, email, senha_hash, perfil, ativo) VALUES (?, ?, ?, ?, 1)',
      [nome.trim(), email.trim().toLowerCase(), hashSenha(senha), 'supervisor']
    );

    const novoUsuario = {
      id: String(result.insertId),
      nome: nome.trim(),
      email: email.trim().toLowerCase(),
      perfil: 'supervisor'
    };
    const token = gerarToken(novoUsuario, 12, 'sessao');

    res.json({ ok: true, token, usuario: novoUsuario });
  } catch (err) {
    if (err.code === 'ER_DUP_ENTRY') {
      return res.status(400).json({ error: 'Já existe uma conta cadastrada com este e-mail.' });
    }
    res.status(500).json({ error: err.message });
  }
});

// Solicitar token de criação de nova senha
app.post('/api/auth/solicitar-nova-senha', async (req, res) => {
  try {
    const { email } = req.body;
    if (!email) return res.status(400).json({ error: 'Informe o e-mail cadastrado.' });

    const [rows] = await pool.query('SELECT * FROM usuarios WHERE email = ? LIMIT 1', [email.trim().toLowerCase()]);
    if (rows.length === 0) {
      return res.status(404).json({ error: 'Nenhuma conta encontrada com este e-mail.' });
    }
    const u = rows[0];
    if (!u.ativo) {
      return res.status(403).json({ error: 'Conta desativada. Contate o administrador.' });
    }

    const resetToken = gerarToken(u, 1, 'reset_senha');
    res.json({
      ok: true,
      resetToken,
      nome: u.nome,
      mensagem: 'Solicitação validada! Defina sua nova senha abaixo.'
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Efetivar a nova senha usando o token de recuperação
app.post('/api/auth/redefinir-senha', async (req, res) => {
  try {
    const { resetToken, novaSenha } = req.body;
    if (!resetToken || !novaSenha || novaSenha.length < 6) {
      return res.status(400).json({ error: 'A nova senha deve ter pelo menos 6 caracteres.' });
    }
    const payload = validarToken(resetToken, 'reset_senha');
    if (!payload) {
      return res.status(401).json({ error: 'Solicitação expirada ou inválida. Solicite novamente.' });
    }

    await pool.query('UPDATE usuarios SET senha_hash = ? WHERE id = ?', [hashSenha(novaSenha), payload.id]);
    res.json({ ok: true, mensagem: 'Nova senha criada com sucesso! Já pode entrar no sistema.' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/auth/me', autenticar, (req, res) => {
  res.json({ usuario: req.user });
});

app.post('/api/auth/alterar-senha', autenticar, async (req, res) => {
  try {
    const { senhaAtual, novaSenha } = req.body;
    if (!senhaAtual || !novaSenha || novaSenha.length < 6) {
      return res.status(400).json({ error: 'A nova senha deve ter pelo menos 6 caracteres.' });
    }
    const [rows] = await pool.query('SELECT * FROM usuarios WHERE id = ?', [req.user.id]);
    if (rows.length === 0 || !verificarSenha(senhaAtual, rows[0].senha_hash)) {
      return res.status(400).json({ error: 'Senha atual incorreta.' });
    }
    await pool.query('UPDATE usuarios SET senha_hash = ? WHERE id = ?', [hashSenha(novaSenha), req.user.id]);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ==================== GESTÃO DE USUÁRIOS (ADMINISTRADOR) ====================
app.get('/api/usuarios', autenticar, async (req, res) => {
  try {
    const [rows] = await pool.query('SELECT id, nome, email, perfil, ativo, criado_em FROM usuarios ORDER BY perfil, nome');
    res.json(rows.map(u => ({ ...u, id: String(u.id), ativo: Boolean(u.ativo) })));
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/usuarios', autenticar, exigirAdministrador, async (req, res) => {
  try {
    const { nome, email, senha, perfil } = req.body;
    if (!nome || !email || !senha || senha.length < 6) {
      return res.status(400).json({ error: 'Preencha nome, e-mail e senha (mínimo 6 caracteres).' });
    }
    const perfilValido = perfil === 'administrador' ? 'administrador' : 'supervisor';
    await pool.query(
      'INSERT INTO usuarios (nome, email, senha_hash, perfil, ativo) VALUES (?, ?, ?, ?, 1)',
      [nome.trim(), email.trim().toLowerCase(), hashSenha(senha), perfilValido]
    );
    res.json({ ok: true });
  } catch (err) {
    if (err.code === 'ER_DUP_ENTRY') {
      return res.status(400).json({ error: 'Já existe um usuário cadastrado com este e-mail.' });
    }
    res.status(500).json({ error: err.message });
  }
});

app.patch('/api/usuarios/:id/toggle', autenticar, exigirAdministrador, async (req, res) => {
  try {
    if (String(req.user.id) === String(req.params.id)) {
      return res.status(400).json({ error: 'Você não pode bloquear seu próprio acesso.' });
    }
    await pool.query('UPDATE usuarios SET ativo = IF(ativo=1, 0, 1) WHERE id = ?', [req.params.id]);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ==================== ALERTAS DE INCONSISTÊNCIA (ADMIN -> SUPERVISORES) ====================
app.get('/api/alertas', autenticar, async (req, res) => {
  try {
    const [rows] = await pool.query(`
      SELECT
        a.*,
        adm.nome AS admin_nome,
        sup.nome AS supervisor_nome,
        res_u.nome AS resolvido_por_nome,
        o.nome AS obra_nome
      FROM alertas_inconsistencia a
      LEFT JOIN usuarios adm ON adm.id = a.admin_id
      LEFT JOIN usuarios sup ON sup.id = a.supervisor_id
      LEFT JOIN usuarios res_u ON res_u.id = a.resolvido_por
      LEFT JOIN obras o ON o.id = a.obra_id
      ORDER BY FIELD(a.status, 'pendente', 'resolvido'), a.criado_em DESC
    `);

    res.json(rows.map(r => ({
      id: String(r.id),
      adminId: String(r.admin_id),
      adminNome: r.admin_nome || 'Administrador',
      supervisorId: r.supervisor_id ? String(r.supervisor_id) : '',
      supervisorNome: r.supervisor_nome || 'Todos os Supervisores',
      obraId: r.obra_id ? String(r.obra_id) : '',
      obraNome: r.obra_nome || 'Geral / Não especificada',
      modulo: r.modulo,
      descricao: r.descricao,
      status: r.status,
      respostaSupervisor: r.resposta_supervisor || '',
      resolvidoPorNome: r.resolvido_por_nome || '',
      resolvidoEm: r.resolvido_em || '',
      criadoEm: r.criado_em
    })));
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/alertas', autenticar, exigirAdministrador, async (req, res) => {
  try {
    const { supervisorId, obraId, modulo, descricao } = req.body;
    if (!modulo || !descricao || !descricao.trim()) {
      return res.status(400).json({ error: 'Informe o módulo/campo e a descrição da inconsistência encontrada.' });
    }
    await pool.query(
      `INSERT INTO alertas_inconsistencia (admin_id, supervisor_id, obra_id, modulo, descricao, status)
       VALUES (?, ?, ?, ?, ?, 'pendente')`,
      [req.user.id, supervisorId || null, obraId || null, modulo.trim(), descricao.trim()]
    );
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.patch('/api/alertas/:id/resolver', autenticar, exigirSupervisor, async (req, res) => {
  try {
    const { respostaSupervisor } = req.body;
    await pool.query(
      `UPDATE alertas_inconsistencia
       SET status = 'resolvido',
           resposta_supervisor = ?,
           resolvido_por = ?,
           resolvido_em = NOW()
       WHERE id = ?`,
      [respostaSupervisor ? respostaSupervisor.trim() : 'Inconsistência corrigida pelo supervisor.', req.user.id, req.params.id]
    );
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/alertas/:id', autenticar, exigirAdministrador, async (req, res) => {
  try {
    await pool.query('DELETE FROM alertas_inconsistencia WHERE id = ?', [req.params.id]);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ==================== CARGA COMPLETA INICIAL ====================
app.get('/api/dados-completos', autenticar, async (req, res) => {
  try {
    const [empreiteiros] = await pool.query(
      'SELECT id, nome, documento AS doc, telefone AS tel, especialidade AS esp FROM empreiteiros ORDER BY nome'
    );
    const [obrasRows] = await pool.query('SELECT * FROM obras ORDER BY id DESC');
    const [etapasRows] = await pool.query('SELECT * FROM obra_etapas ORDER BY id ASC');
    const [diarioRows] = await pool.query('SELECT * FROM obra_diario ORDER BY id ASC');

    const obras = obrasRows.map(o => ({
      id: String(o.id),
      nome: o.nome,
      empreiteiroId: String(o.empreiteiro_id),
      status: o.status,
      sindico: o.sindico || '',
      sindicoIni: o.sindico_ini || '',
      sindicoFim: o.sindico_fim || '',
      novoSindico: o.novo_sindico || '',
      novoSindicoIni: o.novo_sindico_ini || '',
      novoSindicoFim: o.novo_sindico_fim || '',
      inicio: o.data_inicio || '',
      diasUteis: o.dias_uteis || '',
      termino: o.data_termino || '',
      feriadosRegionais: o.feriados_regionais || '',
      valorInicial: Number(o.valor_inicial),
      valorTotal: Number(o.valor_total),
      infoImportante: o.info_importante || '',
      etapas: etapasRows
        .filter(e => e.obra_id === o.id)
        .map(e => ({
          id: String(e.id),
          nome: e.nome,
          tipo: e.tipo,
          valor: Number(e.valor),
          pago: Number(e.pago)
        })),
      diario: diarioRows
        .filter(d => d.obra_id === o.id)
        .map(d => ({
          id: String(d.id),
          num: d.numero,
          data: d.data_registro || '',
          texto: d.texto
        }))
    }));

    const [medicoesRows] = await pool.query('SELECT * FROM medicoes ORDER BY id DESC');
    const medicoes = medicoesRows.map(m => ({
      id: String(m.id),
      numero: m.numero,
      empreiteiroId: String(m.empreiteiro_id),
      obraId: String(m.obra_id),
      etapaId: m.etapa_id ? String(m.etapa_id) : '',
      etapaNome: m.etapa_nome,
      data: m.data_pagamento,
      valor: Number(m.valor),
      obs: m.observacoes || ''
    }));

    const [datasRows] = await pool.query('SELECT * FROM datas_medicoes ORDER BY data_programada ASC');
    const datasMedicoes = datasRows.map(d => ({
      id: String(d.id),
      empreiteiroId: String(d.empreiteiro_id),
      obraId: String(d.obra_id),
      data: d.data_programada,
      status: d.status,
      obs: d.observacao || ''
    }));

    const [maxSeq] = await pool.query('SELECT COALESCE(MAX(CAST(numero AS UNSIGNED)), 0) + 1 AS prox FROM medicoes');

    res.json({
      empreiteiros: empreiteiros.map(e => ({ ...e, id: String(e.id) })),
      obras,
      medicoes,
      datasMedicoes,
      seqPagamento: Number(maxSeq[0].prox || 1)
    });
  } catch (err) {
    res.status(500).json({ error: 'Erro ao carregar dados do MySQL', details: err.message });
  }
});

// ==================== 1. CRUD EMPREITEIROS (APENAS SUPERVISOR) ====================
app.post('/api/empreiteiros', autenticar, exigirSupervisor, async (req, res) => {
  try {
    const { nome, doc, tel, esp } = req.body;
    const [result] = await pool.query(
      'INSERT INTO empreiteiros (nome, documento, telefone, especialidade) VALUES (?, ?, ?, ?)',
      [nome, doc || null, tel || null, esp || null]
    );
    res.json({ id: String(result.insertId), nome, doc, tel, esp });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/empreiteiros/:id', autenticar, exigirSupervisor, async (req, res) => {
  try {
    const { nome, doc, tel, esp } = req.body;
    await pool.query(
      'UPDATE empreiteiros SET nome=?, documento=?, telefone=?, especialidade=? WHERE id=?',
      [nome, doc || null, tel || null, esp || null, req.params.id]
    );
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/empreiteiros/:id', autenticar, exigirSupervisor, async (req, res) => {
  try {
    await pool.query('DELETE FROM empreiteiros WHERE id=?', [req.params.id]);
    res.json({ ok: true });
  } catch (err) {
    res.status(400).json({ error: 'Não é possível excluir empreiteiro com obras vinculadas.' });
  }
});

// ==================== 2. CRUD OBRAS (APENAS SUPERVISOR) ====================
app.post('/api/obras', autenticar, exigirSupervisor, async (req, res) => {
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const o = req.body;

    const [resObra] = await conn.query(
      `INSERT INTO obras (
        nome, empreiteiro_id, status, sindico, sindico_ini, sindico_fim,
        novo_sindico, novo_sindico_ini, novo_sindico_fim,
        data_inicio, dias_uteis, data_termino, feriados_regionais,
        valor_inicial, valor_total, info_importante
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        o.nome, o.empreiteiroId, o.status,
        o.sindico || null, o.sindicoIni || null, o.sindicoFim || null,
        o.novoSindico || null, o.novoSindicoIni || null, o.novoSindicoFim || null,
        o.inicio || null, o.diasUteis || null, o.termino || null, o.feriadosRegionais || null,
        o.valorInicial || 0, o.valorTotal || 0, o.infoImportante || null
      ]
    );

    const obraId = resObra.insertId;
    for (const et of (o.etapas || [])) {
      await conn.query(
        'INSERT INTO obra_etapas (obra_id, nome, tipo, valor, pago) VALUES (?, ?, ?, ?, ?)',
        [obraId, et.nome, et.tipo, et.valor || 0, et.pago || 0]
      );
    }
    for (const d of (o.diario || [])) {
      await conn.query(
        'INSERT INTO obra_diario (obra_id, numero, data_registro, texto) VALUES (?, ?, ?, ?)',
        [obraId, d.num, d.data || null, d.texto]
      );
    }

    await conn.commit();
    res.json({ id: String(obraId), ok: true });
  } catch (err) {
    await conn.rollback();
    res.status(500).json({ error: err.message });
  } finally {
    conn.release();
  }
});

app.put('/api/obras/:id', autenticar, exigirSupervisor, async (req, res) => {
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const obraId = req.params.id;
    const o = req.body;

    await conn.query(
      `UPDATE obras SET
        nome=?, empreiteiro_id=?, status=?, sindico=?, sindico_ini=?, sindico_fim=?,
        novo_sindico=?, novo_sindico_ini=?, novo_sindico_fim=?,
        data_inicio=?, dias_uteis=?, data_termino=?, feriados_regionais=?,
        valor_inicial=?, valor_total=?, info_importante=?
      WHERE id=?`,
      [
        o.nome, o.empreiteiroId, o.status,
        o.sindico || null, o.sindicoIni || null, o.sindicoFim || null,
        o.novoSindico || null, o.novoSindicoIni || null, o.novoSindicoFim || null,
        o.inicio || null, o.diasUteis || null, o.termino || null, o.feriadosRegionais || null,
        o.valorInicial || 0, o.valorTotal || 0, o.infoImportante || null,
        obraId
      ]
    );

    const idsMantidos = [];
    for (const et of (o.etapas || [])) {
      if (et.id && /^\d+$/.test(String(et.id))) {
        await conn.query(
          'UPDATE obra_etapas SET nome=?, tipo=?, valor=?, pago=? WHERE id=? AND obra_id=?',
          [et.nome, et.tipo, et.valor || 0, et.pago || 0, et.id, obraId]
        );
        idsMantidos.push(Number(et.id));
      } else {
        const [ins] = await conn.query(
          'INSERT INTO obra_etapas (obra_id, nome, tipo, valor, pago) VALUES (?, ?, ?, ?, ?)',
          [obraId, et.nome, et.tipo, et.valor || 0, et.pago || 0]
        );
        idsMantidos.push(ins.insertId);
      }
    }

    if (idsMantidos.length > 0) {
      await conn.query(`DELETE FROM obra_etapas WHERE obra_id=? AND id NOT IN (${idsMantidos.join(',')})`, [obraId]);
    } else {
      await conn.query('DELETE FROM obra_etapas WHERE obra_id=?', [obraId]);
    }

    await conn.query('DELETE FROM obra_diario WHERE obra_id=?', [obraId]);
    for (const d of (o.diario || [])) {
      await conn.query(
        'INSERT INTO obra_diario (obra_id, numero, data_registro, texto) VALUES (?, ?, ?, ?)',
        [obraId, d.num, d.data || null, d.texto]
      );
    }

    await conn.commit();
    res.json({ ok: true });
  } catch (err) {
    await conn.rollback();
    res.status(500).json({ error: err.message });
  } finally {
    conn.release();
  }
});

app.delete('/api/obras/:id', autenticar, exigirSupervisor, async (req, res) => {
  try {
    await pool.query('DELETE FROM obras WHERE id=?', [req.params.id]);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ==================== 3. MEDIÇÕES (APENAS SUPERVISOR) ====================
app.post('/api/medicoes', autenticar, exigirSupervisor, async (req, res) => {
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const {
      numero, empreiteiroId, obraId, data,
      etapaId, valorPago,
      despNome, despValor, despEtapaId,
      obs
    } = req.body;

    let nomesRegistrados = [];

    if (valorPago > 0 && etapaId) {
      const [etRows] = await conn.query('SELECT * FROM obra_etapas WHERE id=? AND obra_id=? FOR UPDATE', [etapaId, obraId]);
      if (etRows.length === 0) throw new Error('Etapa não encontrada.');
      const et = etRows[0];
      const saldo = Number(et.valor) - Number(et.pago);
      if (valorPago > saldo + 0.009) throw new Error('Valor pago excede o saldo disponível da etapa.');

      await conn.query('UPDATE obra_etapas SET pago = pago + ? WHERE id=?', [valorPago, etapaId]);
      nomesRegistrados.push(et.nome);
    }

    if (despValor > 0 && despNome && despEtapaId) {
      const [origRows] = await conn.query('SELECT * FROM obra_etapas WHERE id=? AND obra_id=? FOR UPDATE', [despEtapaId, obraId]);
      if (origRows.length === 0) throw new Error('Etapa de origem para desconto não encontrada.');
      const orig = origRows[0];
      const saldoOrig = Number(orig.valor) - Number(orig.pago);
      if (despValor > saldoOrig + 0.009) throw new Error('Saldo insuficiente na etapa de origem.');

      await conn.query('UPDATE obra_etapas SET valor = valor - ? WHERE id=?', [despValor, despEtapaId]);

      const nomeDespCompleto = `[Despesa/Prejuízo] ${despNome} (Descontado de: ${orig.nome})`;
      await conn.query(
        'INSERT INTO obra_etapas (obra_id, nome, tipo, valor, pago) VALUES (?, ?, ?, ?, ?)',
        [obraId, nomeDespCompleto, 'Despesa Extra', despValor, despValor]
      );
      nomesRegistrados.push(nomeDespCompleto);
    }

    const totalMedicao = Number(valorPago || 0) + Number(despValor || 0);
    const [resMed] = await conn.query(
      `INSERT INTO medicoes (numero, empreiteiro_id, obra_id, etapa_id, etapa_nome, data_pagamento, valor, observacoes)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [numero, empreiteiroId, obraId, etapaId || null, nomesRegistrados.join(' + '), data, totalMedicao, obs || null]
    );

    await conn.query(
      `UPDATE datas_medicoes SET status='realizado'
       WHERE id = (
         SELECT id FROM (
           SELECT id FROM datas_medicoes WHERE obra_id=? AND status='programado' ORDER BY data_programada ASC LIMIT 1
         ) tmp
       )`,
      [obraId]
    );

    await conn.commit();
    res.json({ id: String(resMed.insertId), ok: true });
  } catch (err) {
    await conn.rollback();
    res.status(400).json({ error: err.message });
  } finally {
    conn.release();
  }
});

app.delete('/api/medicoes/:id', autenticar, exigirSupervisor, async (req, res) => {
  try {
    await pool.query('DELETE FROM medicoes WHERE id=?', [req.params.id]);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ==================== 4. CRONOGRAMA DE DATAS (APENAS SUPERVISOR) ====================
app.post('/api/datas-medicoes/lote', autenticar, exigirSupervisor, async (req, res) => {
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const { itens } = req.body;
    for (const item of (itens || [])) {
      await conn.query(
        'INSERT INTO datas_medicoes (empreiteiro_id, obra_id, data_programada, status, observacao) VALUES (?, ?, ?, ?, ?)',
        [item.empreiteiroId, item.obraId, item.data, item.status || 'programado', item.obs || null]
      );
    }
    await conn.commit();
    res.json({ ok: true });
  } catch (err) {
    await conn.rollback();
    res.status(500).json({ error: err.message });
  } finally {
    conn.release();
  }
});

app.patch('/api/datas-medicoes/:id/toggle', autenticar, exigirSupervisor, async (req, res) => {
  try {
    await pool.query(
      `UPDATE datas_medicoes SET status = IF(status='realizado', 'programado', 'realizado') WHERE id=?`,
      [req.params.id]
    );
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/datas-medicoes/:id', autenticar, exigirSupervisor, async (req, res) => {
  try {
    await pool.query('DELETE FROM datas_medicoes WHERE id=?', [req.params.id]);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, async () => {
  console.log(`Servidor Gestão de Obras rodando na porta ${PORT}`);
  await garantirAdminInicial();
});
