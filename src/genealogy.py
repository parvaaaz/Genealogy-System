K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]

def generate_hash(message: bytearray) -> bytearray:
    """Return a SHA-256 hash from the message passed.
    The argument should be a bytes, bytearray, or
    string object."""

    if isinstance(message, str):
        message = bytearray(message, 'ascii')
    elif isinstance(message, bytes):
        message = bytearray(message)
    elif not isinstance(message, bytearray):
        raise TypeError

    length = len(message) * 8 
    message.append(0x80)
    while (len(message) * 8 + 64) % 512 != 0:
        message.append(0x00)

    message += length.to_bytes(8, 'big')

    assert (len(message) * 8) % 512 == 0, "Padding did not complete properly!"

    blocks = [] 
    for i in range(0, len(message), 64):
        blocks.append(message[i:i+64])

    h0 = 0x6a09e667
    h1 = 0xbb67ae85
    h2 = 0x3c6ef372
    h3 = 0xa54ff53a
    h5 = 0x9b05688c
    h4 = 0x510e527f
    h6 = 0x1f83d9ab
    h7 = 0x5be0cd19

    for message_block in blocks:
        message_schedule = []
        for t in range(0, 64):
            if t <= 15:
                message_schedule.append(bytes(message_block[t*4:(t*4)+4]))
            else:
                term1 = _sigma1(int.from_bytes(message_schedule[t-2], 'big'))
                term2 = int.from_bytes(message_schedule[t-7], 'big')
                term3 = _sigma0(int.from_bytes(message_schedule[t-15], 'big'))
                term4 = int.from_bytes(message_schedule[t-16], 'big')

                schedule = ((term1 + term2 + term3 + term4) % 2**32).to_bytes(4, 'big')
                message_schedule.append(schedule)

        assert len(message_schedule) == 64

        a = h0
        b = h1
        c = h2
        d = h3
        e = h4
        f = h5
        g = h6
        h = h7

        for t in range(64):
            t1 = ((h + _capsigma1(e) + _ch(e, f, g) + K[t] +
                   int.from_bytes(message_schedule[t], 'big')) % 2**32)

            t2 = (_capsigma0(a) + _maj(a, b, c)) % 2**32

            h = g
            g = f
            f = e
            e = (d + t1) % 2**32
            d = c
            c = b
            b = a
            a = (t1 + t2) % 2**32

        h0 = (h0 + a) % 2**32
        h1 = (h1 + b) % 2**32
        h2 = (h2 + c) % 2**32
        h3 = (h3 + d) % 2**32
        h4 = (h4 + e) % 2**32
        h5 = (h5 + f) % 2**32
        h6 = (h6 + g) % 2**32
        h7 = (h7 + h) % 2**32

    return ((h0).to_bytes(4, 'big') + (h1).to_bytes(4, 'big') +
            (h2).to_bytes(4, 'big') + (h3).to_bytes(4, 'big') +
            (h4).to_bytes(4, 'big') + (h5).to_bytes(4, 'big') +
            (h6).to_bytes(4, 'big') + (h7).to_bytes(4, 'big'))

def _sigma0(num: int):
    """As defined in the specification."""
    num = (_rotate_right(num, 7) ^
           _rotate_right(num, 18) ^
           (num >> 3))
    return num

def _sigma1(num: int):
    """As defined in the specification."""
    num = (_rotate_right(num, 17) ^
           _rotate_right(num, 19) ^
           (num >> 10))
    return num

def _capsigma0(num: int):
    """As defined in the specification."""
    num = (_rotate_right(num, 2) ^
           _rotate_right(num, 13) ^
           _rotate_right(num, 22))
    return num

def _capsigma1(num: int):
    """As defined in the specification."""
    num = (_rotate_right(num, 6) ^
           _rotate_right(num, 11) ^
           _rotate_right(num, 25))
    return num

def _ch(x: int, y: int, z: int):
    """As defined in the specification."""
    return (x & y) ^ (~x & z)

def _maj(x: int, y: int, z: int):
    """As defined in the specification."""
    return (x & y) ^ (x & z) ^ (y & z)

def _rotate_right(num: int, shift: int, size: int = 32):
    """Rotate an integer right."""
    return (num >> shift) | (num << size - shift)


class Individual:
    def __init__(self, name):
        self.name = name
        self.children = []

    def add_child(self, child):
        self.children.append(child)

class Genealogy:
    def __init__(self):
        self.root = None
        self.size = 0

    def add(self, name, parent_name=None):
        new_individual = Individual(name)
        self.size += 1

        if parent_name is None and not self.root:
            self.root = new_individual
        else:
            parent = self.find_individual(self.root, parent_name)
            if parent:
                parent.add_child(new_individual)
            else:
                print(f"Parent not found.")

    def find(self, name):
        individual = self.find_individual(self.root, name)
        return name == individual.name

    def find_individual(self, root, name):
        if root is None:
            return None

        if root.name == name:
            return root

        for child in root.children:
            result = self.find_individual(child, name)
            if result:
                return result

        return None

    def delete(self, name):
        individual = self.find_individual(self.root, name)
        if individual:
            parent = self.find_parent(self.root, name)
            if parent:
                parent.children.remove(individual)
                self.size -= 1
                for child in individual.children:
                    parent.add_child(child)
                print(f"Individual '{name.hex()}' deleted.")
            else:
                if size == 1:
                    self.root = None 
                    self.size -= 1
                    print(f"Individual '{name.hex()}' deleted.")
                else: 
                    print("You can't delete main root!")
        else:
            print(f"Individual '{name.hex()}' not found.")

    def find_parent(self, root, name):
        if root is None or root.name == name:
            return None

        for child in root.children:
            if child.name == name:
                return root

            result = self.find_parent(child, name)
            if result:
                return result

        return None

    def size(self):
        return self.size

    def is_ancestor(self, ancestor_name, person_name):
        ancestor = self.find_individual(self.root, ancestor_name)
        person = self.find_individual(self.root, person_name)

        if ancestor and person:
            return self._is_ancestor(ancestor, person)
        else:
            return False

    def _is_ancestor(self, ancestor, person):
        if ancestor == person:
            return True

        for child in ancestor.children:
            if self._is_ancestor(child, person):
                return True

        return False

    def are_siblings(self, person1_name, person2_name):
        person1 = self.find_individual(self.root, person1_name)
        person2 = self.find_individual(self.root, person2_name)

        if person1 and person2:
            parent1 = self.find_parent(self.root, person1_name)
            parent2 = self.find_parent(self.root, person2_name)

            if parent1 and parent2:
                return parent1 == parent2

        return False
 
    def find_common_ancestor(self, person1_name, person2_name):
        person1 = self.find_individual(self.root, person1_name)
        person2 = self.find_individual(self.root, person2_name)

        if person1 and person2:
            return self._find_common_ancestor(self.root, person1, person2)

        return None

    def _find_common_ancestor(self, current_node, person1, person2):
        if current_node is None or person1 is None or person2 is None:
            return None

        if current_node == person1 or current_node == person2:
            return current_node

        common_ancestor = None
        for child in current_node.children:
            result = self._find_common_ancestor(child, person1, person2)
            if result:
                if common_ancestor:
                    return current_node
                common_ancestor = result

        return common_ancestor
    
    def find_farthest_descendant_distance(self, name):
        individual = self.find_individual(self.root, name)

        if individual is None:
            print(f"Individual '{name.hex()}' not found in the genealogy.")

        return self._find_farthest_descendant_distance(individual)

    def _find_farthest_descendant_distance(self, current_individual):
        if not current_individual.children:
            return 0

        max_distance = 0
        for child in current_individual.children:
            distance = self._find_farthest_descendant_distance(child)
            if distance is not None:
                max_distance = max(max_distance, distance)

        return 1 + max_distance
    
    def find_most_distant_relatives(self):
        if not self.root:
            return None, None

        max_distance = 0
        most_distant_relatives = (None, None)
        
        leaf_nodes = self.find_leaf_nodes()

        for leaf_node in leaf_nodes:
            distance = self.calculate_distance(self.root, leaf_node)

            if distance > max_distance:
                max_distance = distance
                most_distant_relatives = (self.root, leaf_node)

        for i in range(len(leaf_nodes)):
            for j in range(i + 1, len(leaf_nodes)):
                distance = self.calculate_distance(leaf_nodes[i], leaf_nodes[j])

                if distance > max_distance:
                    max_distance = distance
                    most_distant_relatives = (leaf_nodes[i], leaf_nodes[j])

        return most_distant_relatives

    def calculate_distance(self, individual1, individual2):
        queue = [(individual1, 0)]

        while queue:
            current, distance = queue.pop(0)

            if current == individual2:
                return distance

            for child in current.children:
                queue.append((child, distance + 1))

        return float('inf')

    def find_leaf_nodes(self):
        if not self.root:
            return []

        leaf_nodes = []

        stack = [self.root]

        while stack:
            current = stack.pop()

            if not current.children:
                leaf_nodes.append(current)

            for child in current.children:
                stack.append(child)

        return leaf_nodes

genealogy = Genealogy()
def print_menu():
    print("""\n-------------------------Menu-------------------------
    1. Add Person
    2. Size of Family Tree
    3. Find Person
    4. Delete Person
    5. Check For Ancestor
    6. Check For Siblings
    7. Check For Long Distant Family Relationship
    8. Find Common Ancestor
    9. Find Most Distant Descendant
    10. Find Furthest Relatives
    0. Exit
    """)

while True:
    print_menu()
    choice = input("Enter your choice (0-10): ")
    size = genealogy.size
    if size == 0 and choice != '1'and choice != '2' and choice != '0':
        print("Family Tree is empty! ")
        
    elif choice == '1':
        print("-------------------------Add-------------------------")
        name = input("Please Enter the Person's name: ")
        if size == 0:
            genealogy.add(generate_hash(name))
        else:
            parent = input("Please Enter his/her Father name: ")
            genealogy.add(generate_hash(name) , generate_hash(parent))
        print(f'{generate_hash(name).hex()} has been added')
    
    elif choice == '2':
        print("-------------------------Size-------------------------")
        print(genealogy.size)
        
    elif choice == '3':
        print("-------------------------Find-------------------------")
        name = input("Please Enter the Person's name: ")
        print(genealogy.find(generate_hash(name)))
        
    elif choice == '4':
        print("-------------------------Delete-------------------------")
        name = input("Please Enter the Person's name: ")
        genealogy.delete(generate_hash(name))
        
    elif choice == '5':
        print("-------------------------Ancestor_Check-------------------------")
        parent = input("Please Enter the Fathers name: ")
        child = input("Please Enter the Childs name: ")
        print(genealogy.is_ancestor(generate_hash(parent) , generate_hash(child)))
        
    elif choice == '6':
        print("-------------------------Sibling_Check-------------------------")
        person1 = input("Please Enter the 1st Persons name: ")
        person2 = input("Please Enter the 2nd Persons name: ")
        print(genealogy.are_siblings(generate_hash(person1) , generate_hash(person2)))
    
    elif choice == '7':
        print("-------------------------Long_Releatives-------------------------")
        person1 = input("Please Enter the 1st Persons name: ")
        person2 = input("Please Enter the 2nd Persons name: ")        
        print (not(genealogy.is_ancestor(generate_hash(person1) , generate_hash(person2)) or genealogy.is_ancestor(generate_hash(person2) , generate_hash(person1)) or genealogy.are_siblings(generate_hash(person1) , generate_hash(person2))))

    elif choice == '8':
        print("-------------------------Common_Ancestor-------------------------")
        person1 = input("Please Enter the 1st Persons name: ")
        person2 = input("Please Enter the 2nd Persons name: ")          
        common_ancestor = genealogy.find_common_ancestor(generate_hash(person1) , generate_hash(person2))
        if common_ancestor:
            print(f"The common ancestor is: {common_ancestor.name.hex()}")
            
    elif choice == '9':
        print("-------------------------Farthest_Descendant-------------------------")
        name = input("Please Enter the Person's name: ")
        print(genealogy.find_farthest_descendant_distance(generate_hash(name)))
        
    elif choice == '10':
        print("-------------------------Furthest_Relatives-------------------------")
        most_distant_relatives = genealogy.find_most_distant_relatives()
        if most_distant_relatives[0] and most_distant_relatives[1]:
            print("Most Distant Relatives:")
            print(most_distant_relatives[0].name.hex())
            print(most_distant_relatives[1].name.hex())
        else:
            print("No individuals in the genealogy.")
        
    elif choice == '0':
        break

    else:
        print("Invalid INPUT.Please TRY AGAIN!")