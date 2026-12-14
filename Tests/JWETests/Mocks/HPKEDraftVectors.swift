/*
 * Copyright 2024 Gonçalo Frade
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import Foundation
import JSONWebAlgorithms
import JSONWebKey

/// The examples of appendix A of
/// [Use of HPKE with JWE](https://datatracker.ietf.org/doc/draft-ietf-jose-hpke-encrypt/), draft 22,
/// for the algorithms this library supports. Each has the recipient's private key, a flattened JSON
/// JWE with additional authenticated data and a compact JWE.
struct HPKEDraftVector {
    let algorithm: KeyManagementAlgorithm
    let jwkJSON: String
    let flattenedJSON: String
    let compact: String

    var jwk: JWK {
        get throws { try JSONDecoder().decode(JWK.self, from: Data(jwkJSON.utf8)) }
    }

    static let plaintext = """
        You can trust us to stick with you through thick and thin-to the bitter end. And you can \
        trust us to keep any secret of yours-closer than you keep it yourself. But you cannot \
        trust us to let you face trouble alone, and go off without a word. We are your friends, \
        Frodo.
        """
    static let additionalAuthenticatedData = "The Fellowship of the Ring"

    static let integrated: [HPKEDraftVector] = [.hpke0, .hpke1, .hpke2, .hpke3, .hpke4, .hpke7]
    static let keyEncryption: [HPKEDraftVector] = [.hpke0KE, .hpke1KE, .hpke2KE, .hpke3KE, .hpke7KE]

    static let hpke0 = HPKEDraftVector(
        algorithm: .hpke0,
        jwkJSON: #"""
            {"kty":"EC","crv":"P-256","x":"qy-BxXhaelX9Fqe8muRTu8HhseHYgMMGxyfAnIy0MC0","y":"ctfHN7Y4pkj\#
            7vZI-sgJ6BqsYwG-PDnB8j7TsfzHHJOI","d":"aAKxBMAkNm2AZDGv7LN5yodDwahJ5rKbrgiiz3dUIH4","alg":"H\#
            PKE-0","use":"enc","kid":"KfvD-eYaynUKba0ow-v9uoEV-twV6mYDyiAOWO6LoPM"}
            """#,
        flattenedJSON: #"""
            {"protected":"eyJhbGciOiJIUEtFLTAiLCJraWQiOiJLZnZELWVZYXluVUtiYTBvdy12OXVvRVYtdHdWNm1ZRHlpQU\#
            9XTzZMb1BNIn0","aad":"VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc","encrypted_key":"BNC1LPfAH7I5Fxi7\#
            X7lrQLFkdpZcSGoXpBw4FYvCY1wZqAX53caa-lyNLPHkzwQMAMFHoOoN_TRGSzb2Gw4aDlA","ciphertext":"I0sH6\#
            mQa6r-mgLHqI23-wzBmsTULQoNtANiHF_incW5y5BIB7qo0XN3NoOqf1IvH1UEfE1_Tu9Baf6M3z_E9eJK1oDV1Q8A6V\#
            nZUnhj0cf2UNQhufoVJOlpbPolLiecxwitIqYKPKfzJmG1uZ7lA0xUAiNPkUR9OSHpLYr9HWAa1DWDbczWOMtFnxCJwd\#
            -PfyjX5-5-X6kAcdj5z-Kx4losmN2k7r2T1BUnHNnZlSgcz5nSZBxvKqkXX3xl0Tw9ys--37IJD7UcIFfST6b0PXHzuK\#
            Sw-attSD_67SRcpcxUTm3nyvtroYF8sg0ztQLuNkC-gwe7-uxPNO2iBDIypgImhvlTaAEcuHJDtFgU5geIXFMAlMDAg7\#
            cSk4ssR"}
            """#,
        compact: #"""
            eyJhbGciOiJIUEtFLTAiLCJraWQiOiJLZnZELWVZYXluVUtiYTBvdy12OXVvRVYtdHdWNm1ZRHlpQU9XTzZMb1BNIn0.\#
            BKqUaiyoPbH1jnjApcpjGqswg7npGSSXFcFv1nGaL6YYs3S27c8Yi5V5rsds91bV_UjdqzLlj2zuuAPWetLMab8..fO8\#
            VQt1DsdgtijGci90sO8sNvws6im8Yko4NnMWXVAM5GaHbHYRSGnjs6M7GnkcaTrEjy8cxDDLZFKTwMdYGOjYBsbTVVAo\#
            IImVd8tXZNjQswaPU8t8OP1jCwo6iw8t4-Hm6hCE61uzhEd_r9XkN4blHjrcAoCICcwqn_5lgJCTPQezJtiTAhrtHpC1\#
            quPA3aO2Pyhui5CzOtk967IC8v28jq6K7C3mbu-m10bo0aWqdybibCiiS5A89PXFWurW83HNnJFdoiqZRTtF4d_OAQ2J\#
            q9FCrahrh43Xqp1z3HYjf73_rOHYWXzv8jGorDAKjsPgxYN_9TgGUstjiRIMLj9dJXxqrPkRLQ4VSAzVWCNe5MabAR1s\#
            FFB5tx_gA.
            """#
    )

    static let hpke1 = HPKEDraftVector(
        algorithm: .hpke1,
        jwkJSON: #"""
            {"kty":"EC","crv":"P-384","x":"CTphb4EF35SSZgrk9rYHXkdalQLTGRApFRiAF8eVteQtOIZRbZKV0iEv9eiSE\#
            lLT","y":"6KddFD8aAVzoJNq1Jr_4oZ3t7SGZm3qgXMHN7sB_KAlxTydxRaVXArFKQyyffOj6","d":"UzFpz5G-_kW\#
            kiCKWCWdRXFxVoz9fTY4u9I_XmfPoOI7eEf0glEARLbsx06wb1EYu","alg":"HPKE-1","use":"enc","kid":"K4P\#
            -SJHnqUpz-qTXlYCBV6ITFu8sH_gsx2KGMEcjk9s"}
            """#,
        flattenedJSON: #"""
            {"protected":"eyJhbGciOiJIUEtFLTEiLCJraWQiOiJLNFAtU0pIbnFVcHotcVRYbFlDQlY2SVRGdThzSF9nc3gyS0\#
            dNRWNqazlzIn0","aad":"VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc","encrypted_key":"BFX1YGr3AR4szfTM\#
            VMWctHh2LGBPFdGdJCfft3QYR0mL-zCeJgZkcYzFlD1EID8dFfDv_YNU8DRmm3qzQ8oMsW4ZA3Qs_iQpaEVj3AOsNWFD\#
            -yLq1dt1fF4r6VAufu0unw","ciphertext":"_AB6I_8GkA-U9Il2XFNJ3kBDAJ9P1erWUzWzBFgRFM1NhlkE6phABL\#
            mhTNc517Vk-YJ0P_7WQqbUnMwgRBQYDycPdhh11ZGvRYI6EjbHXRD8ctVDX_WaWE6RPfY3GxA1Rplh5ZcKYus2Pln1nO\#
            seFvC9NEZkuLNLyM8jBVgwq_EQtH1GQlSZwK8I1TyBOcBtWcXnYqy-XK8Rbj3eifbQESKZPedVqMXcQ03u4xdikZp5aq\#
            LJCLmwN16pYTgSzXDW0d0IHPc1tqLF4eUFrFfPokckpe92pP5q1DMetRLP7G46oPLXMBQ8tFd_FxtdVF1mrqV3l2KB-J\#
            C6unu9ZWwEBt6s-p1xZ2jjIiqTC0Hy-0pK8YmfOEKj5SKk_re1"}
            """#,
        compact: #"""
            eyJhbGciOiJIUEtFLTEiLCJraWQiOiJLNFAtU0pIbnFVcHotcVRYbFlDQlY2SVRGdThzSF9nc3gyS0dNRWNqazlzIn0.\#
            BG5NsNBMLw2aHZgcyEGwC2D5L3NQqWp6TCVneiNrWzK9OCuIqpZ6mxkTxf-UXtO2BiQjFLSm2GCnPItrjFEjHzTvg_aP\#
            UjZVNsSWFhgHseLC40zvBvBqhqGyRT1btnzhYw..k283DSyVnTKkfQnB0ngaY03st55x1OBqHLvnvp7VM0jA-yxgC7Qg\#
            dAiyDCxfnpBgLE680KyJPJcDo0F9K50O2wZOBC5VAPUZlvkOkGucTvEfnVn6HPd1c-Btpm4eMEHOzEZ69nMQptgOtaA_\#
            XTdhiA34CX_bMaPO0MwrXu76HrMlfSXZ1C-298ZPHDOBHUx4IJROJaXMh4NKq76VLkIsdAdgguT4SXaTYBka5c1vEcLt\#
            jQh5zKtQHXHHevHO6gZmneYsg6sx-PvrXPItQe33bGwYAJ5zxhKTynoOfDa_zfZFSdWz3OX1wMa8WZMbCU1ibIjiEv0H\#
            1pOO0cs8mt7Xs5xjTqKBlW6m8EecD2H9YBqB4DVbMsckNnxkqIEM.
            """#
    )

    static let hpke2 = HPKEDraftVector(
        algorithm: .hpke2,
        jwkJSON: #"""
            {"kty":"EC","crv":"P-521","x":"ACDaefJAD-xbCAk4C5QadlEtEinEV9JRqyz7MHzSjK-8V2zn0dvNYRtdQYfyd\#
            dZ1LiN9dzTxuyEaqlJ44-NzoJQc","y":"AF9ye0Rd9NTTGSTlkBUcpzXttxHOaTfQi5E6QNublPXTyuRX-X54EDzdy1\#
            tnsBECHNmTAx7rNiR42_Y6ZbKauCTE","d":"APRq4c1AiF5IoYKHKz7TaFknSvSxn-gH5ZurH386OD1dO6I2tcbHlfP\#
            PoFUO8miVUihJuHIpcxDFGIRwe6kgPZ-V","alg":"HPKE-2","use":"enc","kid":"MDVVyxq8x1VX7I1X3oVf3nJ\#
            Y51r55uNlZ9xHpC-7sS0"}
            """#,
        flattenedJSON: #"""
            {"protected":"eyJhbGciOiJIUEtFLTIiLCJraWQiOiJNRFZWeXhxOHgxVlg3STFYM29WZjNuSlk1MXI1NXVObFo5eE\#
            hwQy03c1MwIn0","aad":"VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc","encrypted_key":"BABLi4eakSyaQfL3\#
            PjQqiFyDexcKydTcQirDIQRFF2f9uh9eZUECuH6Ows0u8YFnjCkg3zJ3yR0IX96ZbvHxfEVwgwC231EE1fQQiaHHYCOL\#
            Q8eA7uv8lyLgSk6Z542ocdJUWWbxMMbnBwkEWKnCxYtynpohK_aSvTo1tVceSeZx9wGfOg","ciphertext":"u5D9fU\#
            TR78AJtFaJ0u64aF7t9cBTVcfdP6KCl2atfY8F6RfnejVqeq8kQOGdhwAijGihwWy8-hIVVK0HpT3VZdP1Wblf1FdHdb\#
            tgIt9m8Eb530sDFWmO7hdgz6P_yc134MyA_SXYDpMEP0SEN-q53flL3c-hYpNHVFp6cACAbzZ8Gqg4tomZAuxiuODgrj\#
            14P4gCuhgas8h_AyxDC0kPctSBime1Tcnekp7TnJjVUpcmyzzpSSUwmec1J526NCkbDFLiY1dr3Tq7UjZi6cnfsA00d2\#
            HPWCW8x6UjEY7aehKTKz06_IowoDzeryLGntpYwt9DeJp5ZXeaCd9eLlRDXo70Ow9Wy21flTWDv9h7CVUpNE-JP3ULAF\#
            7FGOiA"}
            """#,
        compact: #"""
            eyJhbGciOiJIUEtFLTIiLCJraWQiOiJNRFZWeXhxOHgxVlg3STFYM29WZjNuSlk1MXI1NXVObFo5eEhwQy03c1MwIn0.\#
            BAAwPUHl_bLWN0BFN3kjTKNBJ5CUlaRVs8MjYuQdjyjVi4RMZj19-5xAajscJ8zRJhAtkMMQaoI316TSY0KJVSynygAg\#
            gzz5tz7I9Y_zJVn_1eIMVKyWZ8Mo0zI7htZSxw0MOcmVfEgxPzSQWDNlsAVrfd06ygq0wOPrV4Rm6mDKEWZNzg..Vgu7\#
            cjxvVby8xIponvp03Zk6sm4mBtu5xYR2fIC_R6WK86ReBTtipkfCOavcLcQKrCeVPtPjnRizaDPXD41IOzrCCWVfTDLV\#
            0Y9OdeDjzLuwBn_5Bj9jO40XvnfPcRCUBINuN-YfUgG0mMBmIbmOCUATQHT6M_cRaY9F861Phu15hURAZCxv5QwY1Xrv\#
            lWceziY1euzMjaQCaTxfa6nsVyr9zd-U8suti2dknVValb0XJRKiBph8pwJ3Zuc7SY1fGYTSIskDkw5NpojtHnzFayla\#
            3w0L3e2vy9EEnJ0UxgO5Sd9inFqXYwV92ZqzrX7Dy4-LkY1JRx7bPMwkMZuCBegz0YcXpwzaJO29sr8Osecmn1UUFKkL\#
            NC6gqjPA.
            """#
    )

    static let hpke3 = HPKEDraftVector(
        algorithm: .hpke3,
        jwkJSON: #"""
            {"kty":"OKP","crv":"X25519","x":"Pyv22rGl5uY-24SOA_wda7PO4bIw6bobrD1_5VgF3H4","d":"VtBu3AuB4\#
            _RKgDCDqj1j-_Kzf12ekvaGxoAGmMDcDks","alg":"HPKE-3","use":"enc","kid":"n9hjOrhXxsQ_lTMu3PqkjH\#
            gwJURHZPF3HY5p-LFEgyg"}
            """#,
        flattenedJSON: #"""
            {"protected":"eyJhbGciOiJIUEtFLTMiLCJraWQiOiJuOWhqT3JoWHhzUV9sVE11M1Bxa2pIZ3dKVVJIWlBGM0hZNX\#
            AtTEZFZ3lnIn0","aad":"VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc","encrypted_key":"Ch0FElgndJcJkvCL\#
            EWpRpYJo3gbwn-CzVke-s_XH5Qc","ciphertext":"9iGWYstawHANKOPNlkohsf0uSr5B1fSsTt5AYJzgI7WckZSyH\#
            ooM2gEGrNf1b8TzPtWAnq7fGXgSTd76-Bg_DsDu-EsdEnb9XE9-7jaLLbP_pJ2JNK6R1k420ZvpTqlAPk0Zu1tW8ZREY\#
            Dtbw0K8aM4gIY4P8vqFba2mJxv0OxEXTP5ur2pTOOcWhZ0E4ICUMDD1xcgzgziEsunxeFdU2X2okwVRr6pQP4XIe81bd\#
            e7OY1qhaa84mxmMBNoOBgkE3vlV58KHR_JFKUkGlt_0FKBsrpt1yq9gZUzF2_8uqD1xHiMrw3zyLcKH0hdJvLfZv3s_0\#
            sYAk98tPF4uZVmkyF-FC0n83vghekRCLR_HJg_QZhfWsSAhETnydVyJ"}
            """#,
        compact: #"""
            eyJhbGciOiJIUEtFLTMiLCJraWQiOiJuOWhqT3JoWHhzUV9sVE11M1Bxa2pIZ3dKVVJIWlBGM0hZNXAtTEZFZ3lnIn0.\#
            UkLR0N2IgxHkSZMhcCfxVO_F12kcq32ccJ8x8M4MfBE..I8Obflj3vInszfr9sC1tnnhaGPSGAL9L1-mURYJqYWWxTlI\#
            0OZrFSKiPY7dAuyrITxTiaboZTF2yNo0swzp8S5DTil1KdxCzrMUtz5Lb-rMbR5Q5uNO7NXegJceIQkR8p7iMfNXETCI\#
            8Pv36J45yDQDHrjNc6ZuJ8Xn6pHNFFot67L1GI0ULsrS2TCqztg2p76A1nObMGvA-1w5zwU6NN7p9WPCrvIKwO6MIl-L\#
            R4MV0-jnlmd5dlw3wGP5DDfqms7lZNbZ5X2d5U0s_7aT4Zar6ixUZrI6bSj4gntrEg8nLz9IlBT6tE6Gic3I2Abxbj1E\#
            wn20WAZetzAQzWNdJk7lIZYAJZLeeBip605kw5DuwSEK_3jlXnPsDO3Zs.
            """#
    )

    static let hpke4 = HPKEDraftVector(
        algorithm: .hpke4,
        jwkJSON: #"""
            {"kty":"OKP","crv":"X25519","x":"N5icT6hvBDpsc9a2t1mXfsDBGsvi4VNTNoINejK5nCY","d":"0EeYQgglJ\#
            kckhiVP5aGzyrQHepapUd39QlbI53HnWOQ","alg":"HPKE-4","use":"enc","kid":"EMf0FmafX1CDECti7cvCWZ\#
            ddOvzvPf3_nmXI39eiO18"}
            """#,
        flattenedJSON: #"""
            {"protected":"eyJhbGciOiJIUEtFLTQiLCJraWQiOiJFTWYwRm1hZlgxQ0RFQ3RpN2N2Q1daZGRPdnp2UGYzX25tWE\#
            kzOWVpTzE4In0","aad":"VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc","encrypted_key":"WPuUGt62N-ZPXl0I\#
            MvwqVI5AuWnkn-ShiF3T5xF2KAQ","ciphertext":"dKwJ1poXJWUfVzLGr1UbCfJpZ8bx4tLlzFMwlcb-RN4do0umq\#
            fRc_J70pxgWt6MEpFxAFd8ZzDUzGtjZbt4k1c5vcCX8_XLT87JUYEAFLcPzgT6pdqgEjOJHd3E84HgphLSC-D117RVpH\#
            H-lkUp7NKg8hbJ67ZrDnPvT_JwpAw8898diWI-Gys3K6tSox0RLHFVldHTjJQWE28EPWWJ6ewklqd28rgTMc8zm2lpap\#
            a3p5hOSYxUB2IQ6CkU7U7SaPNrW3VspdVCbpjajOchTWIBokxihbxyIH3IT5xMhYjhcrkFRLbF1X_adZjTF1nQFXnBSy\#
            nAnEs5q2RBExeNLYb6Dc9TDDzjV009xEqX7mpsrhJKlkw5-SlFIsaF4"}
            """#,
        compact: #"""
            eyJhbGciOiJIUEtFLTQiLCJraWQiOiJFTWYwRm1hZlgxQ0RFQ3RpN2N2Q1daZGRPdnp2UGYzX25tWEkzOWVpTzE4In0.\#
            Y2SoN-pcwe65RNXeomaV8hgkqY5sBn1t9VLp2Y9_1UU..qQJ1rsCOLV0Z2sFQh1MjkYP2Lmu2O_4g2JWWxWSJNqgvPVm\#
            XoEoW7Ls7WNcW49aSYJiAmT_J_W3TfhP48qPpsAuaLP1MK4iA-hWF0LLfCAQM5wST86_eO2ewwSfXEwTsJoMeqw2A4lT\#
            ifulJmNT8IXHzhU7SmmLuRoni_MUpD5NzCy7_M4yb5v1wQ0CcbjiBJZn14Y9dufP0v6kFoR50ca95rIflu54TH_i-Z9C\#
            ReJHZBmlcKcsuejfP7HCpQx60VRCpFZ9IsSIQgGJu4QSMzQToDZW6vhnSQBzeqafxC4082Lrh3YlQ21CCJ6AjOEuStYv\#
            vtYd6Yem9GxG17Y_Q-b5yePFrn2gHa0j7avoqKQqTjiuTGjruFejEBjnj.
            """#
    )

    static let hpke7 = HPKEDraftVector(
        algorithm: .hpke7,
        jwkJSON: #"""
            {"kty":"EC","crv":"P-256","x":"z860carZ9CSxTjXo7MK65h_TaZX7ipi2iUh_Bh-VP54","y":"i9X0v8PwcNg\#
            bsoMhAz-_W2OPaFU--BQAgWVzJVOfedo","d":"nklFxo0VoD3POieIKD2I_6O4pyuoX1755y_r8My3kL4","alg":"H\#
            PKE-7","use":"enc","kid":"YGdLPiZno0vV3kJKu4kEMQEjK3_upFF2D_lFDf1FFwk"}
            """#,
        flattenedJSON: #"""
            {"protected":"eyJhbGciOiJIUEtFLTciLCJraWQiOiJZR2RMUGlabm8wdlYza0pLdTRrRU1RRWpLM191cEZGMkRfbE\#
            ZEZjFGRndrIn0","aad":"VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc","encrypted_key":"BJsgimlSAygpn6mE\#
            rqMkZcmzVLsX6V9aYArVYAjg2LEi2shWQopeMMr5n4VNH_kCeuqXRd2LtFjQd2eWsXTAcs8","ciphertext":"ny4HV\#
            MntsCPyijVFtO41pSpN_jusNGtAaYjD_glEgkQlnMlJuDyiTbL9_IgWjcmaQv-ahcToh6pussscT37Oki95DB56UEK1s\#
            gwv23m54UgDFDS3Q2UI48pRzgsONMJdc46-UjqCXvDgbGZfA7Afn-mCGJZo90Tr2QyDMpevwYv4-Zd6ldw2QrF7pUXXO\#
            LUP8yh2Y8qZB7JkyUvN5gH8QIgIcC11a-2-YWWSO3JgpJ4R51YESAOJ6MbaW2otZU7JY9GW7dKpwd3mym6IxJ4onwSvA\#
            BkmVaFSqxOEBlStSLirlR0sf1q9HK_gn8HHNjlaNNja2yE3C42ESTWAoH1uapvfMaQJE1ZWG7ru77nMBQJPRxAb-dXTU\#
            Ja3jeVF"}
            """#,
        compact: #"""
            eyJhbGciOiJIUEtFLTciLCJraWQiOiJZR2RMUGlabm8wdlYza0pLdTRrRU1RRWpLM191cEZGMkRfbEZEZjFGRndrIn0.\#
            BL2AEDUZhRslwuzyKdVKVaGwBpFly_SgLlxy2wTg42Vyfob2tCdv0SgN6OMR16kilUZ17jafK0Gzw0plYKGm08Y..0-D\#
            VK3WNJxSSX4hn0KgFlV4vRS4iJLiNCmjl9J4QKCYiOzmdHmWXvB4MS56wOmpVhDbboVIC0wOBxsUlWIXIg6N9DSlu-iw\#
            lgiqrVj2v61LrX-qjB7MAg0X5DQJSOWg-saAkhf2lEJ4z0meZIdAlY93_vgAUHKoHsSp_EciL28JtLrBU18WHv34eHON\#
            zWsVYdj-ycaBqLUAkcfYrlNZrVpCR6OdNXkuOmkhqrIZjFEl67VZVY5NfbvyFRAkkqgd42wvATdGk2gw_jDZe1fvzGNu\#
            V-e5UCrHQ-5Es2rmsLe-nfeB_9iUe-2nZswWS2qndvz6ZANF9Kj2QMJXCLN7RRSLLjP58sxoyDZC8nRBdJxsJKXc8G5e\#
            YFLJ1Bc4w.
            """#
    )

    static let hpke0KE = HPKEDraftVector(
        algorithm: .hpke0KE,
        jwkJSON: #"""
            {"kty":"EC","crv":"P-256","x":"erH26InyPQifTIwmyKs63u4SUzglAHXNm2ZWT2LQ-rM","y":"GTGOC0_TnYc\#
            _Cm4dsgY8qdixil7AObs5-Xtk0QJeoH8","d":"MzJOwOcw1LDGZ-Ia6Zz5ay9zWUZKIhXkBcfq0dPA5Do","alg":"H\#
            PKE-0-KE","use":"enc","kid":"23i_7tQXiLxih47kQtE2yHy7d8q253Kp9R9i6aDyHng"}
            """#,
        flattenedJSON: #"""
            {"protected":"eyJhbGciOiJIUEtFLTAtS0UiLCJraWQiOiIyM2lfN3RRWGlMeGloNDdrUXRFMnlIeTdkOHEyNTNLcD\#
            lSOWk2YUR5SG5nIiwiZW5jIjoiQTEyOEdDTSIsImVrIjoiQkNlSmd0RGZGeVdtTDlJek0yT1Vnd1owWm9tWHVhb3BEcW\#
            5fR0JYX2V4N0pENlRyWWpLOUI5R2ZRYWhIamRuTGlsQ2V6WlNSX2NvaUtnVC1IQVhnSlFNIn0","aad":"VGhlIEZlbG\#
            xvd3NoaXAgb2YgdGhlIFJpbmc","iv":"hsc8LLwbgwf33MdT","ciphertext":"vwkACubXsG6xfuEbeZW24DJWq-Z\#
            lRExN1uaTyfwaNoCwDaURkrC0Vkc5w9B_KntgOMYvOgAVfSkqkztcRFX-AKIaOKGKYvPAY9ujuQtyA7SFMvaOjmao2XD\#
            96LtoeexaYrganCxHvJhjgyRH8xpb_QYVUGdmpjj9r_uNqZVTAuuUlrE87LbGkNaQuHpRCpYG7JbYHp8Sovnbepy84OR\#
            GXkhg7KamMfQQQ_ob5C5aY0g2BBqRgyuNErzDCq3RVVo91ddpGbSys25jlvAbqziBW1YOLIoLoGJDdqbykKzjravg1R1\#
            g7QCOpdN0ozcE_oEEHFEyRTilYRkxH_CqV2hxhakqDpGj3Q9qHGigJEk","tag":"Afab-bCOAfBSYJgIsaxxZQ","en\#
            crypted_key":"-mXiAU7aot-kdZ8KhWDoM_jXHk6_B5g0vH77u6r49os"}
            """#,
        compact: #"""
            eyJhbGciOiJIUEtFLTAtS0UiLCJraWQiOiIyM2lfN3RRWGlMeGloNDdrUXRFMnlIeTdkOHEyNTNLcDlSOWk2YUR5SG5n\#
            IiwiZW5jIjoiQTEyOEdDTSIsImVrIjoiQk4xRWI1bVFCZTgyLVRpWTJYc0xjWEhmb3ZjNWFxajRIRW5Ick10aFFoMDhq\#
            UDl5Vjd2U3VBZjZuYjNLQ3pSUWJmbHlGV2k3bDlrR3BtTm1xaTNYaW1RIn0.lnz6tY7OMgEqr2dUBFLhbRV5SV5NnnE7\#
            5YoGf8fdCdQ.B01l-CsTkWGSh-8o.n33IRmokhNrqtaG5AL9COw-bVmYiPqCLBgludwQF3hyMYuagt4xxbKA2YdLHzgY\#
            k4ZCZQRdK5UJJcIKUsBsWNyDYhS0oZVcxq3wXOeG6jkEqUCzTU3PS0JeLW8uihm9gSjlW42dKUiYjqXL8kIJuWbCxqYs\#
            -Dslm5hfx4u_a06hvIRvJjVVQ4eWZMtUo5nIumyyid9qKwFFo_BLXaSxRZ7sa4TSRpu1Qywl8t3HcnnKThFfCSc6jIcJ\#
            3O9GIFXMDKqzBiciaxjim3xfv6A3qMHmIkF_rTT0dj9qmlolOfZeElX7sseq0EpOe9MPwcpFR3mZVUCe74FGUJNj4szJ\#
            Tb8pVgaZ9Yo5rXFKKn9s.MCd0fKMDwsgD6MW2XKzWWg
            """#
    )

    static let hpke1KE = HPKEDraftVector(
        algorithm: .hpke1KE,
        jwkJSON: #"""
            {"kty":"EC","crv":"P-384","x":"D7VTLUkObllwTg8aYvZPdcnNINDy25kvNre97TKptpQSB6-IjvHLCWQJHzlDi\#
            GYA","y":"njG34YWeObrJ8AUOH4lvqspRcCViqbkn2vUPbcTUUSOub44OkVrFqwznzkdIEKrT","d":"DJll4Ommwo2\#
            1BHxww16GgoGaxXWPKFY6r_ppQ7wRempir7VQ4zr0r8_iqqHf9hUp","alg":"HPKE-1-KE","use":"enc","kid":"\#
            dCxtIy9H8XajATicOvCTQMh4ZPgz6YsOK5ssKHeWWEs"}
            """#,
        flattenedJSON: #"""
            {"protected":"eyJhbGciOiJIUEtFLTEtS0UiLCJraWQiOiJkQ3h0SXk5SDhYYWpBVGljT3ZDVFFNaDRaUGd6NllzT0\#
            s1c3NLSGVXV0VzIiwiZW5jIjoiQTI1NkdDTSIsImVrIjoiQk10NGNmbG4xbk02SU5uUFF1cVRvUEpWamdySlQ1SVNlS3\#
            ZRdE5VX0FHUnR1YWJTeGFhYndjTi13S3pfQU1OUXYxM1VZa0xvSDhxTGlVMHJSeG4ySWoxQVFCUDBXSUY4b0Zsc3g1YU\#
            hWLXY4WWp2bDVzTkg5UnFuNFpiOWplTmNaUSJ9","aad":"VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc","iv":"Wi\#
            1O4jqJpo9trvrT","ciphertext":"GVGKeyg8z5mBfpS-02_JtaGiif95jyOWTHY6VgNgIgj38noe_LceUOkpsHVrTj\#
            _3EBRE_d7U8zsOuSLUVj9PQd-rXy2m8rdUsCkOS9-_0ik4tgH_o2d1wfLH8MTjzYHpcFeIVCX_1w3yRa2fhN7Rg_98A2\#
            Pd_sTH0A2CPtMhvETG-8JRQwlLZTkFWl6jpEQ6qH07NHBpy1QXLsWdHSXIY3Bnusu9EpORV2W40Z8N2RWmtT4rej3Ccg\#
            7JCr-9pBNlKdA6gX_YTRxCFWop1v_567S-qkTcm2eqpGs67S_97BauEzVUMiKqa0sMaz1BwbNoA14Ey3orPEL0suJYxT\#
            Abj8jEo3EDbL_bz0dIsVw","tag":"127mPyxGskfRdYmBmbGm9w","encrypted_key":"-3WGOxsdBssqlYpsWKmSs\#
            4rKWbqh4_guvdNyelGiCoSkSNzC4lRnGxvPOy835mfJ"}
            """#,
        compact: #"""
            eyJhbGciOiJIUEtFLTEtS0UiLCJraWQiOiJkQ3h0SXk5SDhYYWpBVGljT3ZDVFFNaDRaUGd6NllzT0s1c3NLSGVXV0Vz\#
            IiwiZW5jIjoiQTI1NkdDTSIsImVrIjoiQkxyVFI4SEpkcUY4eklnc2h5TmtvaVcyTHplbjdoa2VialhfRDhNMWVtaWg0\#
            Y3JlWFVEUnVtRFVRWFlCZjN5QXdOVWRaNHoyNUExaF9Bd3hPVTNGUWE3S09UT2ZPNUlYVkItT21IcFNVaEpQcHBHSXFy\#
            TjJkOWxWNWZpS0djUkVjZyJ9.biPJlwnk1MoJKdzAXLS9go5jflQ68qihUJqreC4hALwF9nXjghFzKY6yj4hyUtRa.sc\#
            hW4QaSX0SNVOqD.5rtsaBNI2luA7gSzaHub-dSBOOlJkT7FbwtEoJRx8PMiSqtWIDlv21yvUjalft6EYxfQHSjmi0yPV\#
            jhjmpCj26Qga2gkoDLxAgOB4tzpIsk-gSgHY3YpgZLkSyxx-ZhtaAdXphQAzPmaeDjM8_DRnvSzyH-Hwg9HHs7jmIzqJ\#
            VsoBULQop0Lk7brPXiiB5s08F2Ib6rdercbgDTTZdVXcyiNQhKoGBUOjy50FxW4GkuyTW2MH0_0VecBSrAWVg248pJSn\#
            PwvVcdCocPTYmFiSw6M9MSwl3A8KKlU33qUYapB75qOUY2zQmh8IYFFUiyMwLX50EKws1YSmNGHYbp4iDCQ1ZAqTCwY7\#
            oM2JGM.PhKLqKcrR4CexYEDXRlEoA
            """#
    )

    static let hpke2KE = HPKEDraftVector(
        algorithm: .hpke2KE,
        jwkJSON: #"""
            {"kty":"EC","crv":"P-521","x":"AKA9Ra4-VaZVMoXlIbU2DNQSiKe92-zXuGI73CtGpibQbmyTpuLV4TN3UWcGH\#
            pO8krMaStuxuJOToVLqVUWm0zmF","y":"Ac-o4fIpIKZqPQKtEi7f04_vXnW-3BH2K14WSUp_tWsgSuHai8CGuWcwGk\#
            B5iKNpwOvh77Br0Vk69orojXETMy7W","d":"AdeDTmkW31gpYbnoI9V297i0tA28dNYR1VS2lRyn04x9UQItmnUG7fp\#
            2Wc9CQgGd1XCWYjtJsl9IQx8q0ylTKD2T","alg":"HPKE-2-KE","use":"enc","kid":"hsRjjUtVSsbXZr5gfmhz\#
            qZ-RSs-K_ofzOV09sHt6x8w"}
            """#,
        flattenedJSON: #"""
            {"protected":"eyJhbGciOiJIUEtFLTItS0UiLCJraWQiOiJoc1JqalV0VlNzYlhacjVnZm1oenFaLVJTcy1LX29mek\#
            9WMDlzSHQ2eDh3IiwiZW5jIjoiQTI1NkdDTSIsImVrIjoiQkFIbWg0VmVCVEpqTEIwVTJNSG00RG1KMFRGWXFjSC1fRE\#
            9xMFExRDRhYVJpajBfOFR5U2VwMG9TWGNwREtNWVFNejNSN3hFRmVOMmJTcWNoN0U5SThEenR3QkxwWW1ycmFBSzFNdT\#
            dORWhtQmZrM3paYXpmZFlaa2d4ZVVEcV8xOGJLVDRZWjBxZmVpQUNMUzJ4SlJfdUIxT3l0eTU0dmdLS3ZpSi1uRXdaSF\#
            NDcDNFUSJ9","aad":"VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc","iv":"SYlEtaEkTYevJFBW","ciphertext"\#
            :"ZXzPE7tkBWov5kjsQ47b92iXu_t46Et7ndoEe7ZWB6xKz15sC8GL0XKCYJRTueJLMwJsd9jHzcyFrqMp8sDSJMlFSZ\#
            fvlnzLJube8bEByDbIMUvCp7BfyknjwPzkdthDwvU4iaT6ajpgzJ3XeZA44zoEPp8plP7ZSQR8fnuhew1R7XBnpY-dLO\#
            D5DyvPA7D3LRxejD73gooVPsyU_tR3lmpPclXq_KK00XiVnuDjN1w53RmgOPtQ7Tmb4x1xkNcu4e-wCjjF2cZ82WNLjX\#
            hLWFaAlToVrCkyHIy7j_uAWy8w1WyausE5pOGaUuVX2i2jSG6A-zMU4yUsgsv7CbFD866LvykzvmSXT-6MQ5I","tag"\#
            :"3J67UwTJseHhB_oYfWamxA","encrypted_key":"VKWtVxVx6mS9pBXZzkD8Op8f0BFKXVEmd9svXFgXwkMycMXiz\#
            R1zmQdO0_FozxPF"}
            """#,
        compact: #"""
            eyJhbGciOiJIUEtFLTItS0UiLCJraWQiOiJoc1JqalV0VlNzYlhacjVnZm1oenFaLVJTcy1LX29mek9WMDlzSHQ2eDh3\#
            IiwiZW5jIjoiQTI1NkdDTSIsImVrIjoiQkFFTUlGcWlGUHVFekhlb1RIVXFHenV0MWlVY0VsX0lUWGRjNlJKUEhfUWM4\#
            UzdQVkFfcHROMUttLXVMZG9TWWxfRmNlMmdabXpwbjlTRWpiZVRVOXMxOGJ3Q1pxUUpWcXhidF9jVXk2RklFZGsxUEh6\#
            c0F4a1Rfa0NJNjh5R3NJSVZWQ0JBYkROQWhEb1NBOWt3UGVMd29ESXlwUVgwWnBnbW9rVFhVUlVJM0NrVlJTUSJ9.np-\#
            f7Zgo1yJFO4h5HJkPi8EYTsdGFCmnk16aTe4ft5EVXcZhu4HSGpWyNTjxbSKT.Pe4QDK53sKuyRFcy.brG_KUQoD1h52\#
            jWgbDb1zFzbMIfWbBcK-naIdYJtYW5iJ6qw8-a-9FcXL2x2sIRoMsj2KqylIqNCPE9OYr96GWlsYucz-tRHqcwGkoG6J\#
            aUIq3OMxr0MekOfWtII8epaldQw1SyNWenaTc2jGjyoA9MJ78VV_O4uKORhTi4lP8bcv6X-d3utnIeUSgTUQQc4AWBUo\#
            SfymKHeo7gL9ACAwoGSI-mgIeDeI-7K5m18VjD_5rLzTFEKVFhrMB_c7mSVd-_nv6bVtncrros3_5a4I5C5V0s17cTlj\#
            DJOTiR2i4s3iPyVaki8544bIBU0_t6lHFQtotb5ZL8zUP50iyNeYjbXSdwdn1Es3ain4SA.Os8mE9afh0oe6UgoNp6-y\#
            w
            """#
    )

    static let hpke3KE = HPKEDraftVector(
        algorithm: .hpke3KE,
        jwkJSON: #"""
            {"kty":"OKP","crv":"X25519","x":"4XxzVQ5b1_2KId4eH7vCgtTMFS-xpFQdlewl7Ldgwmc","d":"nV8mMuP37\#
            Pu7zvd7i-Fqg8HLYpu2wWOZFb1FdkpV6iY","alg":"HPKE-3-KE","use":"enc","kid":"rZvhw8SPuKMGlrnzm-J\#
            4DZ-G4niXcJkKvb8tAbz4jJc"}
            """#,
        flattenedJSON: #"""
            {"protected":"eyJhbGciOiJIUEtFLTMtS0UiLCJraWQiOiJyWnZodzhTUHVLTUdscm56bS1KNERaLUc0bmlYY0prS3\#
            ZiOHRBYno0akpjIiwiZW5jIjoiQTEyOEdDTSIsImVrIjoiYmI2ZTlwaGtPSkstQ0hkaFR2WDFEVnd1MHNidXhoeUJTWX\#
            FGSXFSWXYwVSJ9","aad":"VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc","iv":"p1k2S0Msw_G9W3jh","ciphert\#
            ext":"AAmFYE2Bd90ybLZfRKLnyaiCFFBICLQ2857GNggF6XHVwRu1BFBgG-kSsGNO_XU1F_KCJIjjmphNm7wjRcSon1\#
            yKrJfgOGPD7X1Ft3O83qyJ0HNHGE1lgwELwYVsbNQ3MnbsrQFXfctTPEPFCqMfkvuNcmxPdXyMUI9jw4vZcPgn7EMDYY\#
            wCnVV4AGJXR-wd6bpYPxoz86k_elWnHtobyGLzSJGvcl2MUvpTThrji_Oi3jel0SevyJpYrJxzzEbPAYAKURdPDxY6fE\#
            GuYPx-eTq12_a5T_buhvKsJnuzUTk1ll4K9Pv6n1b24Fj5oJ6J5sPzehBvDjuJbV2blEoQFAHxpPP34lS4GPqeUPU","\#
            tag":"EtvUOjRzhh3I03xF5A9TOQ","encrypted_key":"otTTPK-6HbSKlyuEjdAQVUQisPPIeePcDf9ASl1rzsI"}
            """#,
        compact: #"""
            eyJhbGciOiJIUEtFLTMtS0UiLCJraWQiOiJyWnZodzhTUHVLTUdscm56bS1KNERaLUc0bmlYY0prS3ZiOHRBYno0akpj\#
            IiwiZW5jIjoiQTEyOEdDTSIsImVrIjoiWGJmaDE5cnBibHBDTHNjOGVqelhUSE9SY1hFa0IwUDJaNkhpcGpONV9VdyJ9\#
            .T5egCQZlUyP8UKtq8XrfHgIbEdNLwID1-nupqh_APHw.Q7ejfTauKt1TiYTW.6KHlyH3zHQlDPTrw3R1v8csmoLs59Q\#
            Y1B2NpWGhD1eoPdHAriRdhz62FY3JbDDykg0u_LfWTs0cMj5xqhAXLYnWFBpWqNlGSAZAcE_S9EBAg02ymscpqhRygMh\#
            u_mPXpLwr8INYCA59utnQN6d4yHcV3LgocTx4OV32wPtm9ztydPGVLA2VQhCDx_AytmkRbiv01WjH71WWvBeSElHBlGl\#
            Nl-6t1sIv8VaTPUpCO3b_iaoLbiRxhH_zTiLsVjJFiR_GeSo7qBnmvEYOvb_QncKGBi3RPwoOJBuI5cEJfVZo2oenqla\#
            61H6glWOazG6lwtgA0Yz4y0b7reLaYISQ_e9hRlohzGjSsHd6WLYw.l7VO2LxXTh-CTI1qDf6FeA
            """#
    )

    static let hpke7KE = HPKEDraftVector(
        algorithm: .hpke7KE,
        jwkJSON: #"""
            {"kty":"EC","crv":"P-256","x":"1nm4Hz__urAJOmnQoT4-Cddab4mIgwNPFpo_mq__Huk","y":"0zf-qAB9KJP\#
            6qgtYNSP6MTdVBxzgBachQ2XdgCsOk8o","d":"8CpCdkAF51G_YJPb29O3LKLBKTibK4FHWO9lYehzLqE","alg":"H\#
            PKE-7-KE","use":"enc","kid":"SMa7O1lSKSi2LJCin1PfZRYA7KGKky5oSfaMO9UOYWA"}
            """#,
        flattenedJSON: #"""
            {"protected":"eyJhbGciOiJIUEtFLTctS0UiLCJraWQiOiJTTWE3TzFsU0tTaTJMSkNpbjFQZlpSWUE3S0dLa3k1b1\#
            NmYU1POVVPWVdBIiwiZW5jIjoiQTI1NkdDTSIsImVrIjoiQkFyRmpzNzhKekJ0aTM0a2toZ3NCanRHOGFGSWduSDBScl\#
            RtczZ2ck00QnVFMUVFajY4RGJBallMenVjWmJnSFpZTk50NjJQOFJTaU5mVWsycjFURFZRIn0","aad":"VGhlIEZlbG\#
            xvd3NoaXAgb2YgdGhlIFJpbmc","iv":"sXE8-PM-BegS6637","ciphertext":"ge8gDn9qTkGUqH53xmrFgSKAqcm\#
            duhDJolm9-sm-tQs5HBc2vgCWwCZbeHc3P64tRAYUTqqlAHrgqYaMxT7EIawB_WVr5yAOdMu4zPsysaUikKAG6aZLywp\#
            dEaOGn6TxCdTUczJQ59bza8JxscPGzPdko8z73QUBnuYnr1lUlJWy9pWj29mwVwGJA0T9AvQucNdgb8lQEEcpPiaajGS\#
            PYIXV6XeKUQlblUstGl1S6dScULaCw5RAX7gAlHmLDMF0QMG8Hpiehok1bfDOE0gRqhlu1ywc69-X_4ESQFc9v4tph7r\#
            6nYBdy9qa-dP_qeVBstgDuvud0kcQH6Xmozg9PTAoS-W7_LA7aIuEmuE","tag":"I7DBYo_2YzG2JC3mWifjFw","en\#
            crypted_key":"BcEhfoYFVMDky_AjhhCCAm97yYO-JgiClODO0rLqq0k0lIPut-RPfaqHKITbK8ng"}
            """#,
        compact: #"""
            eyJhbGciOiJIUEtFLTctS0UiLCJraWQiOiJTTWE3TzFsU0tTaTJMSkNpbjFQZlpSWUE3S0dLa3k1b1NmYU1POVVPWVdB\#
            IiwiZW5jIjoiQTI1NkdDTSIsImVrIjoiQkNreC1vcWRkMG9yNTYydXVJdy1ESzl3WnZRYlZMaWs0a1cxQWNXLXhrbTFN\#
            elgxMm5CWTAyc0J5b252S3ljTmNRZVp1WXh2dmc3RGEwcEQ5WWdOTDRRIn0.w3y9z4g5rGR6jFE0-4fnEzw8ggQB-1EC\#
            teJLFkG9VOMsD7vUzwjUQocHQpza_rn8._ZHPJxfrMRpRsti3.4-7hvn-TE54CZm2h71DE4B-4m7-162t1GVG8fLfYpo\#
            twL5Cit4bO4EcTTZshXpFoltYHiyXnkUhTtv6h1yJ691-ZMM8tdYXbNe9W_aYs6yeK8s-taWVZo7Lcbo7foXNRHk2h-R\#
            g8l_JBzDoMojW8pV5SHUekKw4jcc88XRyhIRiL1yoQ_nIOrlY2mkvUCcmYaq2JKTwXFp01kM9eWBA_kYj0TdVAKnKEsi\#
            zphFrSiXipoLDSDx0nFq6JiiXnBoqase2U9_zqb1i_76PX7oSUuf_oBJL3PF92qNb1rWjhGij7lpff4eA6BuyW2NX2ba\#
            xB5qAZB4KZlFT6w2_LXzytVVEdogi7zmfgmSR4C-Y.Bdp4d-yiZdsAul1rM2jmAA
            """#
    )
}
