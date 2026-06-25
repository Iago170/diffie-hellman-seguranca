"""
=============================================================================
 PROTOCOLO DE TROCA DE CHAVES DIFFIE-HELLMAN
=============================================================================
 Trabalho de Segurança Computacional e Criptografia Aplicada.

 Este módulo implementa o protocolo Diffie-Hellman "honesto", no qual Alice e
 Bob estabelecem um segredo compartilhado sobre um canal inseguro, sem nunca
 transmitir esse segredo.

 Conceito-chave: a operação  pow(g, a, p)  calcula  (g ^ a) mod p  de forma
 eficiente (exponenciação modular rápida). É fácil calcular nesse sentido,
 mas inviável de reverter (Problema do Logaritmo Discreto) -- é nisso que
 reside a segurança do protocolo.
=============================================================================
"""

import random

# Implementação em Python PURO (sem bibliotecas externas), para rodar em
# qualquer máquina com Python 3 instalado.


# ---------------------------------------------------------------------------
# 1. FUNÇÕES AUXILIARES DE TEORIA DOS NÚMEROS
# ---------------------------------------------------------------------------
def eh_primo(n, rodadas=20):
    """Teste de primalidade de Miller-Rabin (probabilístico).

    Retorna True se n é (muito provavelmente) primo. Para números pequenos,
    como os deste trabalho, o resultado é exato na prática.
    """
    if n < 2:
        return False
    # Descarta rapidamente múltiplos de primos pequenos.
    for primo_pequeno in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29):
        if n % primo_pequeno == 0:
            return n == primo_pequeno

    # Escreve n - 1 = d * 2^r com d ímpar.
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1

    for _ in range(rodadas):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)            # exponenciação modular
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False           # composto
    return True


def fatores_primos(n):
    """Retorna o conjunto dos fatores primos distintos de n."""
    fatores = set()
    d = 2
    while d * d <= n:
        while n % d == 0:
            fatores.add(d)
            n //= d
        d += 1
    if n > 1:
        fatores.add(n)
    return fatores


def encontrar_raiz_primitiva(p):
    """Encontra uma raiz primitiva (gerador) módulo o primo p.

    g é raiz primitiva se g^((p-1)/q) mod p != 1 para todo fator primo q de
    (p-1). Isso garante que as potências de g geram todos os elementos do grupo.
    """
    if p == 2:
        return 1
    ordem = p - 1
    fatores = fatores_primos(ordem)
    for g in range(2, p):
        if all(pow(g, ordem // q, p) != 1 for q in fatores):
            return g
    raise ValueError("Raiz primitiva não encontrada (p não é primo?)")


# ---------------------------------------------------------------------------
# 2. GERAÇÃO DE PARÂMETROS PÚBLICOS (p e g)
# ---------------------------------------------------------------------------
def gerar_primo(bits=11):
    """Gera um número primo aleatório com a quantidade de bits informada.

    Para fins didáticos usamos primos pequenos (a saída cabe na tela). Em uso
    real, p deve ter 2048 bits ou mais.
    """
    while True:
        candidato = random.getrandbits(bits) | (1 << (bits - 1)) | 1  # ímpar com bit alto
        if eh_primo(candidato):
            return candidato


def gerar_parametros(bits=11):
    """Gera os parâmetros públicos do protocolo: o primo p e o gerador g.

    - p: número primo grande.
    - g: raiz primitiva módulo p (um "gerador" do grupo).
    Ambos são PÚBLICOS -- podem ser conhecidos por qualquer um, inclusive
    por um atacante.
    """
    p = gerar_primo(bits)
    g = encontrar_raiz_primitiva(p)  # encontra uma raiz primitiva válida para p
    return p, g


# ---------------------------------------------------------------------------
# 2. PARTICIPANTE (representa Alice ou Bob)
# ---------------------------------------------------------------------------
class Participante:
    """Representa um participante do protocolo (Alice ou Bob)."""

    def __init__(self, nome, p, g):
        self.nome = nome
        self.p = p
        self.g = g
        # Segredo PRIVADO: escolhido aleatoriamente e NUNCA transmitido.
        self.privado = random.randint(2, p - 2)
        self.chave_publica = None
        self.segredo = None

    def gerar_chave_publica(self):
        """Calcula a chave pública:  A = g^a mod p  (para Alice).

        Esta é a chave que TRAFEGA pelo canal. Mesmo que interceptada, não
        revela o segredo privado por causa do logaritmo discreto.
        """
        self.chave_publica = pow(self.g, self.privado, self.p)
        return self.chave_publica

    def gerar_segredo_compartilhado(self, chave_publica_do_outro):
        """Deriva o segredo compartilhado a partir da chave pública recebida.

        Alice calcula:  S = B^a mod p
        Bob   calcula:  S = A^b mod p
        Ambos obtêm o mesmo valor: g^(ab) mod p.
        """
        self.segredo = pow(chave_publica_do_outro, self.privado, self.p)
        return self.segredo


# ---------------------------------------------------------------------------
# 3. SIMULAÇÃO PASSO A PASSO
# ---------------------------------------------------------------------------
def simular_diffie_hellman():
    print("=" * 60)
    print("   PROTOCOLO DIFFIE-HELLMAN - TROCA DE CHAVES")
    print("=" * 60)

    # --- Passo 1: parâmetros públicos ---
    p, g = gerar_parametros(bits=11)
    print("\n[PARÂMETROS PÚBLICOS] (conhecidos por todos)")
    print(f"   p (primo)   = {p}")
    print(f"   g (gerador) = {g}")

    # --- Passo 2: criação dos participantes (segredos privados) ---
    alice = Participante("Alice", p, g)
    bob = Participante("Bob", p, g)
    print("\n[SEGREDOS PRIVADOS] (nunca são transmitidos)")
    print(f"   a (Alice) = {alice.privado}")
    print(f"   b (Bob)   = {bob.privado}")

    # --- Passo 3: cálculo e troca das chaves públicas ---
    A = alice.gerar_chave_publica()
    B = bob.gerar_chave_publica()
    print("\n[CHAVES PÚBLICAS] (trafegam pelo canal)")
    print(f"   A = g^a mod p = {A}   (Alice -> Bob)")
    print(f"   B = g^b mod p = {B}   (Bob -> Alice)")

    # --- Passo 4: geração do segredo compartilhado ---
    s_alice = alice.gerar_segredo_compartilhado(B)  # S = B^a mod p
    s_bob = bob.gerar_segredo_compartilhado(A)       # S = A^b mod p
    print("\n[SEGREDO COMPARTILHADO]")
    print(f"   Alice: S = B^a mod p = {s_alice}")
    print(f"   Bob:   S = A^b mod p = {s_bob}")

    print()
    if s_alice == s_bob:
        print(f"[OK] SUCESSO: Alice e Bob compartilham o mesmo segredo: {s_alice}")
    else:
        print("[X] ERRO: os segredos divergiram (nao deveria acontecer).")
    print("=" * 60)


if __name__ == "__main__":
    simular_diffie_hellman()
