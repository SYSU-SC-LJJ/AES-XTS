# ============================================================================================================================================================== #
#  ____                    ______                    ____         ___ ___            ___ ___                    ______                  ____ ____ ____ ____ ___  #
# |\ __\                  /__  __\                  /__ /|       ||_    _|          ||_    _|                  /\____/\                \\—— —— —— —— —— —— —— —\ #
# | \   \                /   /\   \                /   / |         ||  |              ||  |                   / /    \ \               ||___ ____      ____ ___| #
#  \ \   \              /   /||\   \              /   / /          ||  |              ||  |                  / /  /\  \ \                        ||   |          #
#   \ \   \            /   / /\ \   \            /   / /           ||  |              ||  |                 / /  /  \  \ \                       ||   |          #
#    \ \   \          /   / /  \ \   \          /   / /            ||  |___ ___ ___ __||  |                / /  /    \  \ \                      ||   |          #
#     \ \   \        /   / /    \ \   \        /   / /             ||  \—— —— —— —— ——\   |               / /  /      \  \ \                     ||   |          #
#      \ \   \      /   / /      \ \   \      /   / /              ||   ___ ___ ___ ___   |              / /  /___  ___\  \ \                    ||   |          #
#       \ \   \    /   / /        \ \   \    /   / /               ||  |              ||  |             / /  / \— —— —\ \  \ \                   ||   |          #
#        \ \   \  /   / /          \ \   \  /   / /                ||  |              ||  |            / /  /_ __ __ __ _\  \ \                  ||   |          #
#         \ \   \/   / /            \ \   \/   / /                 ||  |              ||  |           / /  /              \  \ \                 ||   |          #
#          \ \ ____ / /              \ \ ____ / /                  ||  |_             ||  |_         / /__/                \__\ \                || _ |          #
#           \/______\/                \/______\/                 || ____ |          || ____ |        \\__/                  \__//                ||___|          #
# ============================================================================================================================================================== #


# python -m XTSmodules.XTS


# ------------------------------------------- 本文件定义 XTS 工作模式 ------------------------------------------- #


# ------------------------------------------------- 头部库导入 ------------------------------------------------- #
from typing import Callable, List

class XTS:
    '''XTS 工作模式，类存有 key1、key2，key1 是加密密钥，key2 是调整值生成密钥'''
    # ============================================================ 初始函数 ============================================================ #
    def __init__(self, key1 : bytes, key2 : bytes, 
                 encrypt_block : Callable[[bytes, bytes, int], bytes],
                 decrypt_block : Callable[[bytes, bytes, int], bytes]):
        '''初始化函数，key1 和 key2 的长度必须相同，并且必须为 16 或 32 字节'''
        len1 = len(key1)
        len2 = len(key2)
        if len1 != len2:
            raise ValueError('key1 和 key2 的长度必须相同')
        elif len1 not in [16, 32]:
            raise ValueError('key1 和 key2 的长度必须为 16 或 32 字节')
        self.__key1 = key1
        self.__key2 = key2
        self.__key_len_bits = len1 * 8
        self.encrypt_block = encrypt_block
        self.decrypt_block = decrypt_block


    # ============================================================ 辅助函数 ============================================================ #
    '''XTS 暂时无辅助函数'''


    # ============================================================ 主体函数 ============================================================ #
    def _block_encrypt(self, text : bytes, tweak : bytes, number : int) -> bytes:
        '''XTS 单块加密函数'''
        e = bytearray(self.encrypt_block(self.__key2, tweak, self.__key_len_bits))
        T = self._poly_mult_with_primitive_element(e, number)
        PP = bytes(a ^ b for a, b in zip(text, T))
        CC = self.encrypt_block(self.__key1, PP, self.__key_len_bits)
        C = bytes(a ^ b for a, b in zip(CC, T))
        return C

    def _block_decrypt(self, text : bytes, tweak : bytes, number : int) -> bytes:
        '''XTS 单块解密函数'''
        e = bytearray(self.encrypt_block(self.__key2, tweak, self.__key_len_bits))
        T = self._poly_mult_with_primitive_element(e, number)
        CC = bytes(a ^ b for a, b in zip(text, T))
        PP = self.decrypt_block(self.__key1, CC, self.__key_len_bits)
        P = bytes(a ^ b for a, b in zip(PP, T))
        return P


    # ============================================================ 静态函数 ============================================================ #
    @staticmethod
    def _poly_mult_with_primitive_element(e : bytearray, j : int, is_e_little = False) -> bytes:
        '''计算 GF(2^128)/[x^128 + x^7 + x^2 + x + 1] 域上 a 与本原元 2 的 j 次幂的乘积'''
        if len(e) != 16:
            raise ValueError('输入元素的长度必须为 16 字节')
        
        # 将 e 转成小端序
        temp = e.copy() if is_e_little else e.copy()[::-1]
        
        # 设置递归迭代对象
        output = [0] * 16
        for i in range(16):
            output[i] = temp[i]

        for _ in range(j):
            for i in range(16):
                t = 135 if i == 0 else 1
                output[i] = (((temp[i] << 1) & 0xFF) ^ ((temp[(i - 1)%16] >> 7) * t))
            temp = output.copy()

        # 按照 output 大端序返回
        return bytes(reversed(output))
    
    @staticmethod
    def _slicing(text : bytes, group_size : int = 16) -> List[bytearray]:
        '''将 text 数据按照 group_size 个 bytes 为一组进行切片，不进行填充。
           返回一个 List[bytearray] 类型的对象，便于后续操作。'''
        Len = len(text)

        # 空对象特殊处理，提高代码的兼容性
        if Len == 0:
            print("Warning: The length of text is 0, so the result is an empty list.")
            return []
        
        # 计算切片次数
        q = Len // group_size
        if Len % group_size == 0:
            times = q  
        else:
            times = q + 1
        res = [bytearray(group_size) for _ in range(times - 1)]  # 预分配空间

        for i in range(times - 1):
            res[i] = bytearray(text[i * group_size : (i + 1) * group_size])
        res.append(bytearray(text[(times - 1) * group_size : ]))  # 最后一个切片单独处理
        
        return res


    # ============================================================ 对外接口 ============================================================ #
    def Encrypt(self, plaintext : bytes, tweak : bytes) -> bytes:
        '''XTS 加密函数，输入 plaintext 和 tweak，输出 ciphertext'''
        blocks = self._slicing(plaintext)
        blocks_len = len(blocks)
        ciphertext = [bytearray(16) for _ in range(blocks_len - 1)]

        for i in range(blocks_len - 2):
            ciphertext[i] = self._block_encrypt(blocks[i], tweak, i)

        b = len(blocks[-1])
        if b == 16:
            ciphertext[-2] = self._block_encrypt(blocks[-2], tweak, blocks_len - 2)
            ciphertext.append(self._block_encrypt(blocks[-1], tweak, blocks_len - 1))
        else:
            CC = self._block_encrypt(blocks[-2], tweak, blocks_len - 2)
            CP = CC[b:]
            PP = blocks[-1] + CP
            ciphertext[-2] = self.encrypt_block(self.__key1, PP, self.__key_len_bits)
            ciphertext.append(CC[:b])

        return b''.join(ciphertext)
    
    def Decrypt(self, ciphertext : bytes, tweak : bytes) -> bytes:
        '''XTS 解密函数，输入 ciphertext 和 tweak，输出 plaintext'''
        blocks = self._slicing(ciphertext)
        blocks_len = len(blocks)
        plaintext = [bytearray(16) for _ in range(blocks_len - 1)]

        for i in range(blocks_len - 2):
            plaintext[i] = self._block_decrypt(blocks[i], tweak, i)

        b = len(blocks[-1])
        if b == 16:
            plaintext[-2] = self._block_decrypt(blocks[-2], tweak, blocks_len - 2)
            plaintext.append(self._block_decrypt(blocks[-1], tweak, blocks_len - 1))
        else:
            PP = self.decrypt_block(self.__key1, blocks[-2], self.__key_len_bits)
            CP = PP[b:]
            CC = blocks[-1] + CP
            plaintext[-2] = self._block_decrypt(CC, tweak, blocks_len - 1)
            plaintext.append(PP[:b])

        return b''.join(plaintext)


# ----------------------------------------------------- 测试 ----------------------------------------------------- # 
'''无法进行测试，标准库里并没有提供 XTS 模式'''


# ----------------------------------------------------- main ----------------------------------------------------- #
'''XTS 暂时无 main'''


# ============================================================================================================================================================== #
#  ____                    ______                    ____         ___ ___            ___ ___                    ______                  ____ ____ ____ ____ ___  #
# |\ __\                  /__  __\                  /__ /|       ||_    _|          ||_    _|                  /\____/\                \\—— —— —— —— —— —— —— —\ #
# | \   \                /   /\   \                /   / |         ||  |              ||  |                   / /    \ \               ||___ ____      ____ ___| #
#  \ \   \              /   /||\   \              /   / /          ||  |              ||  |                  / /  /\  \ \                        ||   |          #
#   \ \   \            /   / /\ \   \            /   / /           ||  |              ||  |                 / /  /  \  \ \                       ||   |          #
#    \ \   \          /   / /  \ \   \          /   / /            ||  |___ ___ ___ __||  |                / /  /    \  \ \                      ||   |          #
#     \ \   \        /   / /    \ \   \        /   / /             ||  \—— —— —— —— ——\   |               / /  /      \  \ \                     ||   |          #
#      \ \   \      /   / /      \ \   \      /   / /              ||   ___ ___ ___ ___   |              / /  /___  ___\  \ \                    ||   |          #
#       \ \   \    /   / /        \ \   \    /   / /               ||  |              ||  |             / /  / \— —— —\ \  \ \                   ||   |          #
#        \ \   \  /   / /          \ \   \  /   / /                ||  |              ||  |            / /  /_ __ __ __ _\  \ \                  ||   |          #
#         \ \   \/   / /            \ \   \/   / /                 ||  |              ||  |           / /  /              \  \ \                 ||   |          #
#          \ \ ____ / /              \ \ ____ / /                  ||  |_             ||  |_         / /__/                \__\ \                || _ |          #
#           \/______\/                \/______\/                 || ____ |          || ____ |        \\__/                  \__//                ||___|          #
# ============================================================================================================================================================== #