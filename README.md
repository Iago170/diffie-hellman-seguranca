# Protocolo de Troca de Chaves Diffie-Hellman

Trabalho acadêmico de **Segurança Computacional e Criptografia Aplicada** sobre o
protocolo de troca de chaves **Diffie-Hellman**, incluindo base teórica, implementação
funcional e simulação de ataque *Man-in-the-Middle* (MITM).

## Conteúdo

| Arquivo | Descrição |
|---|---|
| [`Trabalho_Diffie_Hellman.md`](Trabalho_Diffie_Hellman.md) | Documento acadêmico completo (teoria, matemática, análise de segurança) |
| [`diffie_hellman.py`](diffie_hellman.py) | Implementação funcional do protocolo (Python puro, sem dependências) |
| [`mitm_attack.py`](mitm_attack.py) | Simulação do ataque Man-in-the-Middle |

## Como executar

Requer apenas **Python 3** (nenhuma biblioteca externa).

```bash
# Protocolo honesto: Alice e Bob chegam ao mesmo segredo compartilhado
python diffie_hellman.py

# Ataque MITM: Alice e Bob terminam com chaves DIFERENTES (interceptadas)
python mitm_attack.py
```

## Estrutura do trabalho

1. Introdução — o problema da troca de chaves em canais inseguros
2. Conceitos teóricos — aritmética modular, exponenciação modular, logaritmo discreto
3. O protocolo Diffie-Hellman — passo a passo com exemplos numéricos
4. Implementação — código comentado
5. Ataque Man-in-the-Middle — demonstração da vulnerabilidade
6. Análise de segurança — garantias, limitações e soluções práticas (PKI/TLS)
