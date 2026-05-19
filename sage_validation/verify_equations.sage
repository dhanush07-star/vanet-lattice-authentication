# Sprint-2 SageMath validation for the aggregate verification equation.
# Run with: sage sage_validation/verify_equations.sage

q = 12289
n = 8
m = 16
NU = 4

Zq = Integers(q)
A = random_matrix(Zq, n, m)

def small_vec(length, bound=3):
    return vector(Zq, [ZZ.random_element(-bound, bound + 1) for _ in range(length)])

secret_vectors = []
y_vectors = []
c_values = []
r_values = []
z_values = []

for i in range(NU):
    e_id = small_vec(m)
    e_t = small_vec(m)
    sik = e_id + e_t
    y = small_vec(m)
    c = Zq(ZZ.random_element(1, 997))
    r = A * y
    z = y + c * sik

    secret_vectors.append(sik)
    y_vectors.append(y)
    c_values.append(c)
    r_values.append(r)
    z_values.append(z)

Z = sum(z_values, vector(Zq, [0] * m))
left = A * Z
right = sum([r_values[i] + c_values[i] * (A * secret_vectors[i]) for i in range(NU)], vector(Zq, [0] * n))

print("Sprint-2 aggregate equation validation")
print("A * Z == sum(r_i + c_i * A*sik_i):", left == right)
assert left == right
