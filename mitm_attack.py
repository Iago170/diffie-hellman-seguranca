"""
=============================================================================
 ATAQUE MAN-IN-THE-MIDDLE (MITM) CONTRA O DIFFIE-HELLMAN PURO
=============================================================================
 Trabalho de Segurança Computacional e Criptografia Aplicada.

 Esta simulação demonstra a principal vulnerabilidade do Diffie-Hellman SEM
 autenticação: um atacante ativo (Mallory) posicionado no meio do canal
 consegue estabelecer DUAS chaves separadas -- uma com Alice e outra com Bob.

 Resultado: Alice e Bob acreditam estar conversando entre si, mas na verdade
 ambos estão conversando com Mallory, que lê (e pode alterar) tudo.
=============================================================================
"""

from diffie_hellman import gerar_parametros, Participante


def simular_ataque_mitm():
    print("=" * 60)
    print("   ATAQUE MAN-IN-THE-MIDDLE (MITM) NO DIFFIE-HELLMAN")
    print("=" * 60)

    # --- Parâmetros públicos: conhecidos por todos, inclusive Mallory ---
    p, g = gerar_parametros(bits=11)
    print("\n[PARÂMETROS PÚBLICOS]")
    print(f"   p = {p},  g = {g}")

    # --- Os três participantes ---
    alice = Participante("Alice", p, g)
    bob = Participante("Bob", p, g)
    mallory = Participante("Mallory", p, g)  # o atacante

    # --- Cada um gera sua chave pública ---
    A = alice.gerar_chave_publica()       # Alice -> (canal)
    B = bob.gerar_chave_publica()         # Bob   -> (canal)
    M = mallory.gerar_chave_publica()     # chave forjada de Mallory

    print("\n[CHAVES PÚBLICAS GERADAS]")
    print(f"   A (Alice)   = {A}")
    print(f"   B (Bob)     = {B}")
    print(f"   M (Mallory) = {M}   <- chave forjada do atacante")

    # -----------------------------------------------------------------
    #  O ATAQUE: Mallory intercepta o canal.
    #  - Alice envia A, mas Mallory captura e entrega M para Bob.
    #  - Bob envia B, mas Mallory captura e entrega M para Alice.
    # -----------------------------------------------------------------
    print("\n[ATAQUE MITM] Mallory esta no meio do canal!")
    print("   - Mallory intercepta A e B.")
    print("   - Envia sua propria chave M para os dois lados.")

    # Alice acredita que M veio de Bob -> deriva segredo com Mallory
    s_alice = alice.gerar_segredo_compartilhado(M)   # S1 = M^a mod p

    # Bob acredita que M veio de Alice -> deriva segredo com Mallory
    s_bob = bob.gerar_segredo_compartilhado(M)       # S2 = M^b mod p

    # Mallory deriva os DOIS segredos (conhece A e B interceptados)
    s_mallory_com_alice = mallory.gerar_segredo_compartilhado(A)  # = S1
    s_mallory_com_bob = mallory.gerar_segredo_compartilhado(B)    # = S2

    print("\n[SEGREDOS ESTABELECIDOS]")
    print(f"   Segredo Alice <-> Mallory : {s_alice}")
    print(f"   Segredo Bob   <-> Mallory : {s_bob}")
    print(f"   Mallory ve o lado de Alice: {s_mallory_com_alice}")
    print(f"   Mallory ve o lado de Bob  : {s_mallory_com_bob}")

    print("\n[O QUE ALICE E BOB ACREDITAM]")
    print(f"   Chave que Alice acredita compartilhar com Bob: {s_alice}")
    print(f"   Chave que Bob   acredita compartilhar com Alice: {s_bob}")

    print()
    if s_alice != s_bob:
        print("[X] FALHA DE SEGURANCA: Alice e Bob NAO compartilham a mesma chave!")
        print("   Cada um estabeleceu uma chave diferente com Mallory.")
        print("   Mallory pode decifrar, ler, alterar e recifrar todas as")
        print("   mensagens sem que Alice ou Bob percebam.")
    else:
        print("Alice e Bob compartilham a mesma chave (ataque falhou).")

    # Verificação de que Mallory realmente controla os dois lados
    print("\n[CONFIRMACAO DO CONTROLE DE MALLORY]")
    print(f"   Mallory == Alice ? {s_mallory_com_alice == s_alice}")
    print(f"   Mallory == Bob   ? {s_mallory_com_bob == s_bob}")
    print("=" * 60)


if __name__ == "__main__":
    simular_ataque_mitm()
