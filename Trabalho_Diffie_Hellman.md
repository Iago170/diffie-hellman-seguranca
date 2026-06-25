# Protocolo de Troca de Chaves Diffie-Hellman

### Trabalho de Segurança Computacional e Criptografia Aplicada

---

## Sumário

1. [Introdução](#1-introdução)
2. [Conceitos Teóricos](#2-conceitos-teóricos)
3. [O Protocolo Diffie-Hellman](#3-o-protocolo-diffie-hellman)
4. [Implementação](#4-implementação)
5. [Ataque Man-in-the-Middle (MITM)](#5-ataque-man-in-the-middle-mitm)
6. [Análise de Segurança](#6-análise-de-segurança)
7. [Conclusão](#7-conclusão)
8. [Referências](#8-referências)

---

## 1. Introdução

### O problema da troca de chaves

A criptografia **simétrica** (como AES) é rápida e eficiente, mas possui um requisito
fundamental: tanto quem envia quanto quem recebe a mensagem precisam compartilhar a
**mesma chave secreta**. Surge então um problema aparentemente paradoxal:

> *Como duas pessoas podem combinar uma chave secreta usando um canal de
> comunicação que pode estar sendo observado por terceiros?*

Imagine que Alice queira enviar uma mensagem cifrada para Bob. Antes de cifrar, ela
precisa combinar uma chave com Bob. Mas se ela enviar essa chave pela internet, qualquer
atacante (chamado tradicionalmente de **Eve**, de *eavesdropper* — bisbilhoteiro) que
esteja escutando o canal poderá capturá-la e, com ela, decifrar todas as mensagens.

Antes de 1976, a solução prática era a **troca física de chaves**: malas diplomáticas,
mensageiros de confiança, encontros presenciais. Isso é caro, lento e simplesmente não
escala para a internet, onde duas máquinas que nunca se "viram" antes precisam se
comunicar com segurança em milissegundos.

### A revolução de 1976

Em 1976, **Whitfield Diffie** e **Martin Hellman** publicaram o artigo *"New Directions
in Cryptography"*, apresentando uma solução engenhosa: um método que permite a duas partes
**estabelecerem uma chave secreta compartilhada sobre um canal público e inseguro**, sem
nunca transmitir a chave em si.

A ideia central é brilhante: em vez de enviar a chave, Alice e Bob trocam informações
públicas que, combinadas com seus respectivos segredos privados, permitem que **ambos
cheguem ao mesmo valor secreto** — enquanto um observador externo, mesmo vendo tudo o que
trafega, é incapaz de calcular esse valor em tempo hábil.

Esse protocolo inaugurou a era da **criptografia de chave pública** e é a base de
praticamente toda comunicação segura na internet hoje (HTTPS/TLS, VPNs, SSH, mensageiros
como o Signal e o WhatsApp). Este trabalho explica seu funcionamento, demonstra uma
implementação prática e analisa sua principal vulnerabilidade: o ataque
*Man-in-the-Middle*.

---

## 2. Conceitos Teóricos

O Diffie-Hellman se apoia em alguns conceitos da **teoria dos números**. Vamos construí-los
de forma didática.

### 2.1 Aritmética modular

A aritmética modular é, informalmente, a "matemática do relógio". Em um relógio de 12
horas, se são 10h e passam 5 horas, não chegamos às 15h — chegamos às 3h, porque
"damos a volta". Dizemos que `15 mod 12 = 3`.

Formalmente, a operação **módulo** retorna o **resto da divisão inteira**:

```
a mod n = resto da divisão de a por n
```

Exemplos:

| Operação      | Resultado | Explicação                        |
|---------------|-----------|-----------------------------------|
| `17 mod 5`    | `2`       | 17 = 3×5 + **2**                  |
| `20 mod 7`    | `6`       | 20 = 2×7 + **6**                  |
| `10 mod 10`   | `0`       | divisão exata                     |
| `4 mod 9`     | `4`       | 4 é menor que 9, o resto é o próprio 4 |

A aritmética modular tem uma propriedade essencial para a criptografia: ela "embaralha"
os números dentro de um intervalo fixo `[0, n-1]`, tornando difícil reverter operações.

### 2.2 Exponenciação modular

A **exponenciação modular** combina potenciação com o módulo:

```
resultado = (base ^ expoente) mod n
```

Exemplo:

```
3 ^ 4 mod 5
= 81 mod 5
= 1        (pois 81 = 16×5 + 1)
```

Embora calcular `3^4` seja fácil, na prática os expoentes usados na criptografia têm
**centenas de dígitos**. Calcular `g^a` diretamente geraria um número astronomicamente
grande. Por isso usamos o algoritmo de **exponenciação rápida (square-and-multiply)**, que
calcula o resultado de forma eficiente reduzindo pelo módulo a cada passo. Em Python, isso
já vem pronto na função embutida `pow(base, expoente, n)`.

**Por que essa operação é especial?** Porque ela é **fácil de calcular em um sentido, mas
difícil de reverter** — exatamente a propriedade que a criptografia precisa.

### 2.3 O problema do logaritmo discreto

Considere a equação:

```
A = g ^ a mod p
```

- Se conhecemos `g`, `a` e `p`, calcular `A` é **fácil e rápido** (exponenciação modular).
- Mas se conhecemos `g`, `p` e `A`, descobrir o expoente `a` é **computacionalmente
  difícil**. Esse é o **Problema do Logaritmo Discreto (PLD)**.

A dificuldade vem do fato de que o módulo "embaralha" os resultados de forma imprevisível.
Não existe uma relação de ordem útil: aumentar `a` em 1 não significa que `A` aumenta
proporcionalmente — o valor pode saltar para qualquer lugar dentro de `[0, p-1]`.

> **Analogia:** misturar duas cores de tinta é fácil; separar a mistura de volta nas cores
> originais é praticamente impossível. A exponenciação modular é a "mistura"; o logaritmo
> discreto seria a "separação".

Para números pequenos, é possível resolver o PLD por força bruta (testando todos os valores
de `a`). Mas quando `p` é um primo de **2048 bits ou mais**, nem todos os
supercomputadores do mundo conseguiriam resolvê-lo dentro do tempo de vida do universo
com os algoritmos clássicos conhecidos.

### 2.4 Segurança baseada em dificuldade computacional

Um ponto importante: o Diffie-Hellman **não é matematicamente impossível de quebrar** — é
*computacionalmente inviável* de quebrar. Essa é a base de toda a criptografia moderna:

- A operação direta (cifrar / gerar a chave) é **eficiente** — leva milissegundos.
- A operação inversa (quebrar a chave sem o segredo) é **inviável** — levaria milhões de
  anos com a tecnologia atual.

Essas funções são chamadas de **funções de mão única (one-way functions)**. A segurança do
protocolo repousa na suposição (não provada formalmente, mas amplamente aceita) de que o
Problema do Logaritmo Discreto é genuinamente difícil.

---

## 3. O Protocolo Diffie-Hellman

Agora juntamos os conceitos para descrever o protocolo. O objetivo é que **Alice** e **Bob**
cheguem a um **segredo compartilhado** sem nunca transmiti-lo.

### 3.1 Visão geral dos passos

```
┌─────────────────────────────────────────────────────────────────┐
│  PARÂMETROS PÚBLICOS (conhecidos por todos, inclusive o atacante) │
│      p = número primo grande                                      │
│      g = gerador (raiz primitiva de p)                           │
└─────────────────────────────────────────────────────────────────┘

        ALICE                          BOB
   ┌──────────────┐              ┌──────────────┐
   │ escolhe a    │              │ escolhe b    │   ← segredos PRIVADOS
   │ (privado)    │              │ (privado)    │
   └──────────────┘              └──────────────┘
          │                             │
   A = g^a mod p                 B = g^b mod p     ← chaves PÚBLICAS
          │                             │
          │  ────── envia A ──────►     │
          │  ◄────── envia B ──────     │
          │                             │
   S = B^a mod p                 S = A^b mod p
          │                             │
          └──────► MESMO VALOR! ◄───────┘
              S = g^(ab) mod p
```

### 3.2 Detalhamento passo a passo

**Passo 1 — Parâmetros públicos (`p` e `g`)**

Alice e Bob combinam (ou usam um padrão conhecido) dois números públicos:
- `p`: um número **primo grande**.
- `g`: um **gerador** (também chamado de raiz primitiva módulo `p`).

Esses valores **não são secretos** — podem ser conhecidos por todo mundo, inclusive por um
atacante.

**Passo 2 — Escolha dos segredos privados (`a` e `b`)**

- Alice escolhe aleatoriamente um número secreto `a` e o mantém em segredo.
- Bob escolhe aleatoriamente um número secreto `b` e o mantém em segredo.

Esses são os **únicos valores que nunca trafegam** pelo canal.

**Passo 3 — Cálculo e troca das chaves públicas (`A` e `B`)**

- Alice calcula `A = g^a mod p` e envia `A` para Bob.
- Bob calcula `B = g^b mod p` e envia `B` para Alice.

Mesmo que o atacante intercepte `A` e `B`, ele não consegue extrair `a` nem `b` por causa
do **problema do logaritmo discreto**.

**Passo 4 — Geração do segredo compartilhado (`S`)**

- Alice calcula: `S = B^a mod p`
- Bob calcula:   `S = A^b mod p`

Ambos chegam ao **mesmo valor**! A prova é simples, usando propriedades de potências:

```
Alice:  S = B^a mod p = (g^b)^a mod p = g^(b·a) mod p
Bob:    S = A^b mod p = (g^a)^b mod p = g^(a·b) mod p

Como  b·a = a·b,  então  S = g^(ab) mod p  para ambos.
```

O atacante, para calcular `S`, precisaria de `a` ou `b` — que ele não tem e não consegue
calcular. Esse é o cerne da segurança.

### 3.3 Exemplo numérico simples

Vamos usar números pequenos para ilustrar (na prática seriam enormes):

```
Parâmetros públicos:   p = 23,  g = 5

Alice escolhe:  a = 6        Bob escolhe:  b = 15

Alice calcula:  A = 5^6  mod 23 = 15625 mod 23 = 8
Bob calcula:    B = 5^15 mod 23 = ...        = 19

Trocam: Alice envia A=8, Bob envia B=19

Alice calcula:  S = 19^6  mod 23 = 2
Bob calcula:    S = 8^15  mod 23 = 2

✓ Segredo compartilhado: S = 2
```

Ambos obtiveram `S = 2` sem nunca transmitir esse valor. Um observador veria apenas
`p=23, g=5, A=8, B=19` — e teria que resolver o logaritmo discreto para descobrir `a` ou
`b`.

---

## 4. Implementação

A seguir, a implementação funcional do protocolo em **Python**. O código está dividido em
dois arquivos:

- [`diffie_hellman.py`](diffie_hellman.py) — implementação do protocolo "honesto".
- [`mitm_attack.py`](mitm_attack.py) — simulação do ataque Man-in-the-Middle.

### 4.1 Implementação do protocolo

O arquivo [`diffie_hellman.py`](diffie_hellman.py) contém:

- **Geração de parâmetros** (`gerar_parametros`): gera um primo `p` e um gerador `g`.
- **Classe `Participante`**: representa Alice ou Bob, encapsulando o segredo privado, o
  cálculo da chave pública e a derivação do segredo compartilhado.
- **Simulação passo a passo** (`simular_diffie_hellman`): imprime cada etapa do protocolo.

Trechos principais:

```python
def gerar_chave_publica(self):
    # A = g^a mod p  -- pow(base, expoente, modulo) é a exponenciação modular rápida
    self.chave_publica = pow(self.g, self.privado, self.p)
    return self.chave_publica

def gerar_segredo_compartilhado(self, chave_publica_do_outro):
    # S = (chave_publica_do_outro)^privado mod p
    self.segredo = pow(chave_publica_do_outro, self.privado, self.p)
    return self.segredo
```

Para executar:

```bash
python diffie_hellman.py
```

### 4.2 Saída esperada (exemplo)

```
============================================================
   PROTOCOLO DIFFIE-HELLMAN - TROCA DE CHAVES
============================================================

[PARÂMETROS PÚBLICOS] (conhecidos por todos)
   p (primo)   = 2087
   g (gerador) = 5

[SEGREDOS PRIVADOS] (nunca são transmitidos)
   a (Alice) = 1234
   b (Bob)   = 1987

[CHAVES PÚBLICAS] (trafegam pelo canal)
   A = g^a mod p = 1546   (Alice -> Bob)
   B = g^b mod p =  872   (Bob -> Alice)

[SEGREDO COMPARTILHADO]
   Alice: S = B^a mod p = 1402
   Bob:   S = A^b mod p = 1402

✓ SUCESSO: Alice e Bob compartilham o mesmo segredo: 1402
```

---

## 5. Ataque Man-in-the-Middle (MITM)

### 5.1 A vulnerabilidade

O Diffie-Hellman puro garante **sigilo contra observadores passivos** (que apenas escutam),
mas **não garante autenticação**. Ou seja: Alice não tem como saber se a chave pública que
recebeu veio *realmente* de Bob, ou de um impostor.

Um atacante **ativo** — chamado **Mallory** (de *malicious*) — pode se posicionar no meio do
canal e interceptar a comunicação:

```
   ALICE                    MALLORY                     BOB
     │                    (atacante)                     │
     │ ── A ──►  intercepta!                             │
     │           A_m = g^m mod p  ── A_m ──►             │
     │                                                   │
     │                    ◄── B ──  intercepta!          │
     │  ◄── B_m ──  B_m = g^m mod p                      │
     │                                                   │
  Alice pensa que B_m                          Bob pensa que A_m
   veio de Bob.                                veio de Alice.
     │                                                   │
  Estabelece S1 com               Estabelece S2 com Mallory
  Mallory (não com Bob!)          (não com Alice!)
```

### 5.2 Como o ataque funciona

1. Mallory escolhe seu próprio segredo `m` e calcula `M = g^m mod p`.
2. Quando Alice envia `A`, Mallory **intercepta** e guarda `A`, enviando `M` para Bob no
   lugar.
3. Quando Bob envia `B`, Mallory **intercepta** e guarda `B`, enviando `M` para Alice no
   lugar.
4. Resultado:
   - Alice estabelece um segredo `S1 = M^a mod p = A^m mod p` com **Mallory** (acreditando
     ser Bob).
   - Bob estabelece um segredo `S2 = M^b mod p = B^m mod p` com **Mallory** (acreditando ser
     Alice).

Agora Mallory conhece **as duas chaves** (`S1` e `S2`). Quando Alice envia uma mensagem
cifrada com `S1`, Mallory a decifra, lê (ou altera!) o conteúdo, recifra com `S2` e
repassa para Bob. **Nenhum dos dois percebe** — a comunicação parece funcionar
normalmente.

### 5.3 Demonstração em código

O arquivo [`mitm_attack.py`](mitm_attack.py) simula esse cenário. Ele demonstra
explicitamente que **as chaves de Alice e Bob são diferentes** após o ataque.

Para executar:

```bash
python mitm_attack.py
```

Saída esperada (resumida):

```
[ATAQUE MITM] Mallory está no meio do canal!

   Segredo Alice<->Mallory : 990
   Segredo Bob  <->Mallory : 411

   Chave que Alice acredita compartilhar com Bob: 990
   Chave que Bob   acredita compartilhar com Alice: 411

✗ FALHA DE SEGURANÇA: Alice e Bob NÃO compartilham a mesma chave!
   Mallory consegue ler e modificar todas as mensagens.
```

### 5.4 Impacto da ausência de autenticação

O ataque MITM é possível **única e exclusivamente** porque o Diffie-Hellman puro não
responde à pergunta: *"a chave pública que recebi pertence mesmo a quem eu penso?"*. Sem
autenticação, qualquer entidade no caminho da comunicação pode se passar pelo outro lado.

Isso **não é um defeito matemático** do protocolo — o logaritmo discreto continua sendo
difícil. É uma **limitação de escopo**: o protocolo resolve o problema do *sigilo*, mas não
o da *identidade*.

---

## 6. Análise de Segurança

### 6.1 Por que o protocolo é seguro (contra observadores passivos)

A segurança contra escuta passiva repousa no **Problema do Logaritmo Discreto**. Um
atacante que observa o canal tem acesso a `p`, `g`, `A` e `B`. Para calcular o segredo
`S = g^(ab) mod p`, ele precisaria de `a` ou `b`. Mas:

- Calcular `a` a partir de `A = g^a mod p` é o logaritmo discreto — inviável para `p`
  grande.
- Não há (atualmente) atalho conhecido para calcular `g^(ab)` diretamente a partir de `g^a`
  e `g^b` sem resolver o logaritmo discreto. Essa hipótese é conhecida como
  **Computational Diffie-Hellman Assumption (CDH)**.

Com `p` de 2048 bits ou mais, o ataque por força bruta é computacionalmente impossível com
a tecnologia clássica atual.

### 6.2 Qual problema o protocolo resolve

O Diffie-Hellman resolve o **problema da distribuição de chaves**: permite que duas partes
que nunca se comunicaram antes estabeleçam uma chave secreta compartilhada **sobre um canal
inseguro**, sem necessidade de um encontro prévio ou de um canal seguro pré-existente. Isso
viabilizou a criptografia em escala da internet.

### 6.3 Limitação: o ataque MITM

Como demonstrado na Seção 5, a principal limitação é a **falta de autenticação**, que abre
margem para o ataque Man-in-the-Middle. O protocolo garante *com quem você compartilha um
segredo de forma sigilosa*, mas não garante *quem é essa pessoa*.

Outras considerações de segurança na prática:

- **Parâmetros fracos:** usar um `p` pequeno, não-primo, ou um `g` mal escolhido enfraquece
  o protocolo. Devem-se usar parâmetros padronizados e auditados (ex.: grupos do RFC 3526).
- **Forward Secrecy:** quando `a` e `b` são gerados novos a cada sessão (variante
  *ephemeral*, **DHE/ECDHE**), o comprometimento de uma chave no futuro não expõe sessões
  passadas — uma propriedade muito desejável.
- **Computação quântica:** o algoritmo de Shor, em um computador quântico suficientemente
  grande, resolveria o logaritmo discreto eficientemente. Por isso há pesquisa ativa em
  **criptografia pós-quântica**.

### 6.4 Como o MITM é resolvido na prática

A solução é adicionar uma camada de **autenticação** sobre o Diffie-Hellman, garantindo que
as chaves públicas realmente pertencem a quem diz tê-las enviado:

- **Certificados digitais e PKI (Infraestrutura de Chave Pública):** uma **Autoridade
  Certificadora (CA)** confiável assina digitalmente a chave pública de um servidor. O
  cliente verifica essa assinatura, garantindo a identidade do servidor.

- **Assinaturas digitais:** as partes assinam suas chaves públicas (`A` e `B`) com suas
  chaves privadas de longo prazo (RSA, ECDSA). Mallory não consegue forjar essas assinaturas
  e, portanto, não consegue se passar por Alice ou Bob.

- **TLS (o "S" do HTTPS):** combina exatamente essas peças. Durante o *handshake* TLS, o
  servidor usa Diffie-Hellman (geralmente **ECDHE**, a variante com curvas elípticas) para
  estabelecer o segredo, **autenticado** pelo certificado digital do servidor. É assim que
  seu navegador estabelece uma conexão segura com um banco sem nunca ter combinado uma chave
  antes.

Em resumo: **Diffie-Hellman fornece o sigilo; os certificados/assinaturas fornecem a
autenticação. Juntos, formam um canal seguro completo.**

---

## 7. Conclusão

O protocolo Diffie-Hellman representa um marco na história da criptografia: pela primeira
vez, tornou-se possível estabelecer uma chave secreta compartilhada sobre um canal público,
sem troca física prévia. Sua segurança elegante repousa sobre o **Problema do Logaritmo
Discreto** — fácil de calcular em um sentido, inviável de reverter.

Vimos, porém, que o protocolo em sua forma pura é vulnerável ao **ataque Man-in-the-Middle**,
não por uma falha matemática, mas pela ausência de **autenticação**. A simulação em código
demonstrou concretamente como um atacante consegue estabelecer duas chaves distintas e
interceptar toda a comunicação.

Na prática, essa lacuna é fechada combinando o Diffie-Hellman com **certificados digitais e
assinaturas**, como faz o protocolo **TLS** que protege a web. O Diffie-Hellman continua,
até hoje, sendo um componente essencial — em sua variante moderna **ECDHE** — da segurança
de praticamente toda comunicação digital.

---

## 8. Referências

1. DIFFIE, W.; HELLMAN, M. *New Directions in Cryptography*. IEEE Transactions on
   Information Theory, 1976.
2. STALLINGS, W. *Cryptography and Network Security: Principles and Practice*. Pearson.
3. KATZ, J.; LINDELL, Y. *Introduction to Modern Cryptography*. CRC Press.
4. FERGUSON, N.; SCHNEIER, B.; KOHNO, T. *Cryptography Engineering*. Wiley.
5. RFC 3526 — *More Modular Exponential (MODP) Diffie-Hellman groups for IKE*.
6. RFC 8446 — *The Transport Layer Security (TLS) Protocol Version 1.3*.
