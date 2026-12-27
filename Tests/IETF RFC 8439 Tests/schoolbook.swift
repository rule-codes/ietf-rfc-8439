func schoolbook(_ message: [UInt8], key: [UInt8]) -> [UInt8] {
    func carried(_ digits: [Int]) -> [Int] {
        var (result, carry) = ([Int](), 0)
        for digit in digits {
            result.append((digit + carry) % 256)
            carry = (digit + carry) / 256
        }
        while carry > 0 {
            result.append(carry % 256)
            carry /= 256
        }
        return result
    }
    func reduced(_ digits: [Int]) -> [Int] {
        var rest = carried(digits)
        while rest.count > 17 || rest.count == 17 && rest[16] > 3 {
            var low = Array(rest[..<16]) + [rest[16] % 4]
            for index in 16..<rest.count {
                let above = index + 1 < rest.count ? rest[index + 1] % 4 : 0
                let digit = rest[index] / 4 + above * 64
                if index - 16 < low.count { low[index - 16] += digit * 5 } else { low.append(digit * 5) }
            }
            rest = carried(low)
            while rest.last == 0 { rest.removeLast() }
        }
        return rest + [Int](repeating: 0, count: 17 - rest.count)
    }

    var r = key[..<16].map(Int.init)
    for index in [3, 7, 11, 15] { r[index] %= 16 }
    for index in [4, 8, 12] { r[index] -= r[index] % 4 }

    var total = [Int](repeating: 0, count: 17)
    for start in stride(from: 0, to: message.count, by: 16) {
        for (index, digit) in (message[start...].prefix(16).map(Int.init) + [1]).enumerated() { total[index] += digit }
        var product = [Int](repeating: 0, count: 33)
        for (left, digit) in total.enumerated() {
            for (right, factor) in r.enumerated() { product[left + right] += digit * factor }
        }
        total = reduced(product)
    }

    let wrapped = carried([total[0] + 5] + total[1...])
    if wrapped.count > 17 || wrapped[16] > 3 { total = Array(wrapped[..<16]) + [0] }
    return carried(zip(total, key[16...]).map { $0 + Int($1) }).prefix(16).map { UInt8($0) }
}
