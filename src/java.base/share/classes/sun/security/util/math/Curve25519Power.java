/*
 * Copyright (c) 2026, Oracle and/or its affiliates. All rights reserved.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 * This code is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License version 2 only, as
 * published by the Free Software Foundation.  Oracle designates this
 * particular file as subject to the "Classpath" exception as provided
 * by Oracle in the LICENSE file that accompanied this code.
 *
 * This code is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License
 * version 2 for more details (a copy is included in the LICENSE file that
 * accompanied this code).
 *
 * You should have received a copy of the GNU General Public License version
 * 2 along with this work; if not, write to the Free Software Foundation,
 * Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301 USA.
 *
 * Please contact Oracle, 500 Oracle Parkway, Redwood Shores, CA 94065 USA
 * or visit www.oracle.com if you need additional information or have any
 * questions.
 */

package sun.security.util.math;

import java.math.BigInteger;

/**
 * Fixed addition chains for the prime 2^255 - 19. Callers select these
 * chains only for that prime; the field operations keep their own encoding.
 */
final class Curve25519Power {
    static final BigInteger POW_252_MINUS_3 =
            BigInteger.ONE.shiftLeft(252).subtract(BigInteger.valueOf(3));

    private Curve25519Power() {}

    static ImmutableIntegerModuloP inverse(IntegerModuloP z) {
        return pow(z, true);
    }

    static ImmutableIntegerModuloP pow252Minus3(IntegerModuloP z) {
        return pow(z, false);
    }

    private static MutableIntegerModuloP square(
            MutableIntegerModuloP value, int count) {
        for (int i = 0; i < count; i++) {
            value.setSquare();
        }
        return value;
    }

    private static ImmutableIntegerModuloP pow(IntegerModuloP z,
                                               boolean inverse) {
        MutableIntegerModuloP t0 = z.mutable().setSquare(); // z^2
        MutableIntegerModuloP t1 = t0.mutable();
        square(t1, 2).setProduct(z);                       // z^9
        MutableIntegerModuloP t2 = t1.mutable().setProduct(t0); // z^11
        ImmutableIntegerModuloP z11 = inverse ? t2.fixed() : null;

        t2.setSquare().setProduct(t1);                    // 2^5 - 1
        MutableIntegerModuloP spare = t0;
        t0 = t2;
        t2 = spare;
        t1.setValue(t0);
        square(t1, 5).setProduct(t0);                      // 2^10 - 1
        t0.setValue(t1);
        square(t0, 10).setProduct(t1);                     // 2^20 - 1
        t2.setValue(t0);
        square(t2, 20).setProduct(t0);                     // 2^40 - 1
        square(t2, 10).setProduct(t1);                     // 2^50 - 1
        t1.setValue(t2);
        square(t1, 50).setProduct(t2);                     // 2^100 - 1
        t0.setValue(t1);
        square(t0, 100).setProduct(t1);                    // 2^200 - 1
        square(t0, 50).setProduct(t2);                     // 2^250 - 1

        // Inversion: (2^250 - 1)*32 + 11 = 2^255 - 21.
        // Point decoding: (2^250 - 1)*4 + 1 = 2^252 - 3.
        return square(t0, inverse ? 5 : 2)
                .setProduct(inverse ? z11 : z).fixed();
    }
}
