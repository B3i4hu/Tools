try:
    from os.path import splitext
    from io import BytesIO
    from typing import Iterator
    from lief.PE import parse
    from argparse import ArgumentParser
except ImportError as e:
    print("[-] ", e.args[0], ", use pip install it first, pls!")
    exit()

LOOP_INSTRUCTION = b"\xeb\xfe"

class EntryPointModify:
    def __init__(self, file_path:str):
        self.target = file_path
        self.new_file = BytesIO()
        with open(self.target, 'rb') as fp:
            self.new_file.write(fp.read())
        self.binary = parse(self.target)
        if self.binary is None:
            raise ValueError(f"{self.target} is not PE format.")
    
    def rva_to_offset(self, rva) -> int:
        image_base = self.binary.optional_header.imagebase
        rva = rva - image_base
        for section in self.binary.sections:
            sec_rva = section.virtual_address
            sec_size = section.sizeof_raw_data
            sec_raw = section.pointerto_raw_data
            if (sec_rva <= rva) and (rva < sec_rva + sec_size):
                return sec_raw + (rva - sec_rva)
        return 0
    
    def get_oep(self) -> int:
        entry_point = self.binary.entrypoint
        oep = self.rva_to_offset(entry_point)
        return oep
    
    def get_tls(self) -> Iterator[int]:
        if not self.binary.has_tls:
            return
        for idx, callback in enumerate(self.binary.tls.callbacks):
            if callback == 0:
                break
            yield self.rva_to_offset(callback)
    
    def set_loop_in_offset(self, offset:int):
        self.new_file.seek(offset)
        old_hex = self.new_file.read(len(LOOP_INSTRUCTION))
        self.new_file.seek(offset)
        self.new_file.write(LOOP_INSTRUCTION)
        print(f"Offset: 0x{offset:X}, {{{old_hex.hex(sep=' ').upper()}}} => {{{LOOP_INSTRUCTION.hex(sep=' ').upper()}}}")
    
    def save(self, new_name=None):
        if not new_name:
            name, stuff = splitext(self.target)
            new_name = f"{name}_modify{stuff}"
        self.new_file.seek(0)
        with open(new_name, 'wb') as fp:
            fp.write(self.new_file.getvalue())
        print(f"[+] Save file to: {new_name}")
    
    def __delete__(self):
        self.new_file.close()    
    
  
def main():
    args = ArgumentParser()
    args.add_argument("-f", "--file", type=str, required=True, help="Specified PE file")
    args.add_argument("-m", "--modify", action="store_true", help="Modify OEP to an infinite loop")
    args.add_argument("-t", "--tls", action="store_true", help="Modify TLS_CALLBACK to an infinite loop")
    args = args.parse_args()

    epm = EntryPointModify(args.file)
    if args.modify:
        oep = epm.get_oep()
        epm.set_loop_in_offset(oep)
    if args.tls:
        for tls in epm.get_tls():
            epm.set_loop_in_offset(tls)
    epm.save()

if __name__ == "__main__":
    main()