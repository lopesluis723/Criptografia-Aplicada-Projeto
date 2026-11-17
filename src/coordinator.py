"""Federation Coordinator: regista e revoga membros, gere épocas e chaves de grupo.

O que tem de garantir:
- só membros ativos recebem a chave de grupo da época (confidencialidade);
- um membro revogado deixa de receber chaves novas (revogação);
- cada membro só recebe UM pseudónimo assinado por época (corroborações únicas);
- não sabe que pseudónimo é de quem (assinatura cega -> anonimato).
"""

from src import crypto_utils as cu


class Coordinator:
    def __init__(self, tsa):
        # a TSA serve para marcar o INÍCIO de cada época (ver new_epoch)
        self.tsa = tsa
        # epoch -> n.º de série da TSA no momento em que essa época começou
        self.epoch_start_serial = {}

        # member_id -> {"rsa_pk": ..., "sign_pk": ..., "active": True/False, "joined_epoch": n}
        self.members = {}

        self.epoch = 0
        # epoch -> chave AES-256 dessa época
        self.epoch_keys = {0: cu.new_aes_key()}

        # epoch -> par RSA para a assinatura cega dos pseudónimos DESSA época.
        # Uma chave diferente por época: um certificado de uma época não serve
        # para outra (o Coordinator não vê a época escrita dentro do envelope cego).
        self.blind_keys = {0: cu.new_rsa_keypair()}

        # (member_id, epoch) já pediu pseudónimo?  -> impede pedir dois
        self.pseudonyms_issued = set()

    def blind_pk(self, epoch: int):
        """Chave pública da assinatura cega de uma época (para os membros verificarem)."""
        return self.blind_keys[epoch][1]

    # ------------------------------------------------------------ membros
    def register_member(self, member_id: str, rsa_pk, sign_pk) -> None:
        """Adiciona um membro novo.

        rsa_pk  -> chave pública RSA do membro, para lhe enviar a chave de grupo
        sign_pk -> chave pública Ed25519 de longo prazo (identidade do membro)
        """
        if member_id in self.members:
            raise ValueError(f"o membro {member_id} já está registado")
        self.members[member_id] = {
            "rsa_pk": rsa_pk,
            "sign_pk": sign_pk,
            "active": True,
            "joined_epoch": self.epoch,  # só recebe chaves a partir desta época
        }

    def revoke_member(self, member_id: str) -> None:
        """Revoga um membro: marca-o como inativo e muda de época.

        Ao mudar de época gera-se uma chave nova que o revogado nunca vai receber.
        """
        if not self.is_active(member_id):
            raise ValueError(f"o membro {member_id} não existe ou já está revogado")
        self.members[member_id]["active"] = False
        self.new_epoch()  # chave nova, que o revogado nunca vai receber

    def is_active(self, member_id: str) -> bool:
        """True se o membro existe e não foi revogado."""
        return member_id in self.members and self.members[member_id]["active"]

    def get_sign_pk(self, member_id: str):
        """Chave pública de IDENTIDADE de um membro (o Arbiter usa-a nas disputas)."""
        # também para revogados: um revogado continua responsável pelo que publicou
        return self.members[member_id]["sign_pk"]

    # ------------------------------------------------------------- épocas
    def new_epoch(self) -> int:
        """Incrementa a época e gera uma chave AES nova e um par RSA (assinatura cega) novo."""
        self.epoch += 1
        self.epoch_keys[self.epoch] = cu.new_aes_key()         # chave do grupo nova
        self.blind_keys[self.epoch] = cu.new_rsa_keypair()     # par RSA cego novo

        # pedir um carimbo à TSA: o n.º de série marca o fim da época anterior.
        # Um envelope da época anterior carimbado DEPOIS disto é de um revogado
        # (ou de alguém que tenta enganar) e é rejeitado pelos membros.
        token = self.tsa.timestamp(cu.sha256(f"início da época {self.epoch}".encode()))
        self.epoch_start_serial[self.epoch] = token["serial"]
        return self.epoch

    def epoch_end_serial(self, epoch: int):
        """N.º de série da TSA a partir do qual a época `epoch` já acabou (None se é a atual)."""
        return self.epoch_start_serial.get(epoch + 1)

    def get_epoch_key(self, member_id: str, epoch: int) -> bytes:
        """Devolve a chave da época CIFRADA com a chave RSA do membro.

        - recusar se o membro não existir ou estiver revogado
        - membros que estiveram offline podem pedir épocas antigas
          (mas só épocas em que ainda eram ativos)
        """
        if not self.is_active(member_id):
            raise PermissionError(f"{member_id} não existe ou está revogado")
        membro = self.members[member_id]
        if not membro["joined_epoch"] <= epoch <= self.epoch:
            raise PermissionError(f"{member_id} não tem direito à época {epoch}")
        # cifrada com a chave pública do membro: só ele a consegue abrir
        return cu.rsa_encrypt(membro["rsa_pk"], self.epoch_keys[epoch])

    # --------------------------------------------------------- pseudónimos
    def sign_pseudonym(self, member_id: str, epoch: int, blinded: int) -> int:
        """Assina (às cegas) a chave pública do pseudónimo de um membro.

        O Coordinator sabe QUEM pede, mas não vê O QUE assina (está cegado),
        por isso não consegue ligar o pseudónimo ao membro.

        - recusar se o membro estiver revogado
        - recusar se (member_id, epoch) já estiver em self.pseudonyms_issued
        - só assinar para a época ATUAL, com a chave dessa época
        """
        # 1. um revogado (ou alguém que nunca entrou) não recebe pseudónimo
        if not self.is_active(member_id):
            raise PermissionError(f"{member_id} não existe ou está revogado")
        # 2. só a época atual: assim ninguém junta pseudónimos de épocas antigas
        if epoch != self.epoch:
            raise PermissionError(f"só se assinam pseudónimos da época atual ({self.epoch})")
        # 3. um por membro por época (senão podia corroborar várias vezes)
        if (member_id, epoch) in self.pseudonyms_issued:
            raise PermissionError(f"{member_id} já tem pseudónimo na época {epoch}")
        self.pseudonyms_issued.add((member_id, epoch))

        # 4. assinar com a chave RSA DESTA época, sem ver o que está a assinar
        return cu.blind_sign(self.blind_keys[epoch][0], blinded)
