-- ============================================================================
-- BANCO DE DADOS: SISTEMA DE GESTÃO DE OBRAS, EMPREITEIROS E MEDIÇÕES
-- Controle de Acessos v2 (Auto-cadastro aberto para Supervisores):
--   - supervisor: cria próprio cadastro livremente, registra/edita obras, etapas e medições,
--                 recebe alertas de inconsistências e pode redefinir senha.
--   - administrador: visualização completa + envio de alertas/solicitações de
--                    atualização por inconsistência cadastral + gestão de usuários.
-- ============================================================================

CREATE DATABASE IF NOT EXISTS u559698905_g_obra
  DEFAULT CHARACTER SET utf8mb4
  DEFAULT COLLATE utf8mb4_unicode_ci;

USE u559698905_g_obra_gui;

-- 0. Tabela de Usuários e Permissões
CREATE TABLE IF NOT EXISTS usuarios (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  nome VARCHAR(150) NOT NULL,
  email VARCHAR(180) NOT NULL UNIQUE,
  senha_hash VARCHAR(255) NOT NULL,
  perfil ENUM('administrador', 'supervisor') NOT NULL DEFAULT 'supervisor',
  ativo TINYINT(1) NOT NULL DEFAULT 1,
  criado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  atualizado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- 1. Tabela de Empreiteiros
CREATE TABLE IF NOT EXISTS empreiteiros (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  nome VARCHAR(180) NOT NULL,
  documento VARCHAR(30) NULL,
  telefone VARCHAR(40) NULL,
  especialidade VARCHAR(120) NULL,
  criado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  atualizado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- 2. Tabela de Obras
CREATE TABLE IF NOT EXISTS obras (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  nome VARCHAR(200) NOT NULL,
  empreiteiro_id INT UNSIGNED NOT NULL,
  status ENUM('À Iniciar', 'Em Andamento', 'Interrompida', 'Concluída') NOT NULL DEFAULT 'À Iniciar',
  sindico VARCHAR(150) NULL,
  sindico_ini DATE NULL,
  sindico_fim DATE NULL,
  novo_sindico VARCHAR(150) NULL,
  novo_sindico_ini DATE NULL,
  novo_sindico_fim DATE NULL,
  data_inicio DATE NULL,
  dias_uteis INT UNSIGNED NULL,
  data_termino DATE NULL,
  feriados_regionais TEXT NULL,
  valor_inicial DECIMAL(14,2) NOT NULL DEFAULT 0.00,
  valor_total DECIMAL(14,2) NOT NULL DEFAULT 0.00,
  info_importante TEXT NULL,
  criado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  atualizado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  CONSTRAINT fk_obras_empreiteiro
    FOREIGN KEY (empreiteiro_id) REFERENCES empreiteiros(id)
    ON DELETE RESTRICT ON UPDATE CASCADE
) ENGINE=InnoDB;

-- 3. Tabela de Etapas, Adendos e Despesas Extraordinárias
CREATE TABLE IF NOT EXISTS obra_etapas (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  obra_id INT UNSIGNED NOT NULL,
  nome VARCHAR(220) NOT NULL,
  tipo ENUM('Etapa', 'Adendo', 'Despesa Extra') NOT NULL DEFAULT 'Etapa',
  valor DECIMAL(14,2) NOT NULL DEFAULT 0.00,
  pago DECIMAL(14,2) NOT NULL DEFAULT 0.00,
  criado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_etapas_obra
    FOREIGN KEY (obra_id) REFERENCES obras(id)
    ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB;

-- 4. Tabela de Registros do Diário de Obras (RDO)
CREATE TABLE IF NOT EXISTS obra_diario (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  obra_id INT UNSIGNED NOT NULL,
  numero VARCHAR(50) NOT NULL,
  data_registro DATE NULL,
  texto TEXT NOT NULL,
  criado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_diario_obra
    FOREIGN KEY (obra_id) REFERENCES obras(id)
    ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB;

-- 5. Tabela de Medições / Pagamentos Realizados
CREATE TABLE IF NOT EXISTS medicoes (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  numero VARCHAR(20) NOT NULL,
  empreiteiro_id INT UNSIGNED NOT NULL,
  obra_id INT UNSIGNED NOT NULL,
  etapa_id INT UNSIGNED NULL,
  etapa_nome VARCHAR(255) NOT NULL,
  data_pagamento DATE NOT NULL,
  valor DECIMAL(14,2) NOT NULL DEFAULT 0.00,
  observacoes TEXT NULL,
  criado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_medicoes_empreiteiro
    FOREIGN KEY (empreiteiro_id) REFERENCES empreiteiros(id)
    ON DELETE RESTRICT ON UPDATE CASCADE,
  CONSTRAINT fk_medicoes_obra
    FOREIGN KEY (obra_id) REFERENCES obras(id)
    ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB;

-- 6. Tabela de Cronograma / Datas Programadas de Medições
CREATE TABLE IF NOT EXISTS datas_medicoes (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  empreiteiro_id INT UNSIGNED NOT NULL,
  obra_id INT UNSIGNED NOT NULL,
  data_programada DATE NOT NULL,
  status ENUM('programado', 'realizado') NOT NULL DEFAULT 'programado',
  observacao VARCHAR(255) NULL,
  criado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_datas_empreiteiro
    FOREIGN KEY (empreiteiro_id) REFERENCES empreiteiros(id)
    ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT fk_datas_obra
    FOREIGN KEY (obra_id) REFERENCES obras(id)
    ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB;

-- 7. Tabela de Alertas de Inconsistência (Administrador -> Supervisores)
CREATE TABLE IF NOT EXISTS alertas_inconsistencia (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  admin_id INT UNSIGNED NOT NULL,
  supervisor_id INT UNSIGNED NULL,
  obra_id INT UNSIGNED NULL,
  modulo VARCHAR(80) NOT NULL,
  descricao TEXT NOT NULL,
  status ENUM('pendente', 'resolvido') NOT NULL DEFAULT 'pendente',
  resposta_supervisor TEXT NULL,
  resolvido_por INT UNSIGNED NULL,
  resolvido_em TIMESTAMP NULL,
  criado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_alerta_admin
    FOREIGN KEY (admin_id) REFERENCES usuarios(id)
    ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT fk_alerta_supervisor
    FOREIGN KEY (supervisor_id) REFERENCES usuarios(id)
    ON DELETE SET NULL ON UPDATE CASCADE,
  CONSTRAINT fk_alerta_obra
    FOREIGN KEY (obra_id) REFERENCES obras(id)
    ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB;

CREATE INDEX idx_obras_emp ON obras(empreiteiro_id);
CREATE INDEX idx_obras_status ON obras(status);
CREATE INDEX idx_etapas_obra ON obra_etapas(obra_id);
CREATE INDEX idx_medicoes_obra ON medicoes(obra_id);
CREATE INDEX idx_datas_data ON datas_medicoes(data_programada);
CREATE INDEX idx_alertas_status ON alertas_inconsistencia(status);
