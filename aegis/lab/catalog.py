"""Deterministic content of the AEGIS Shop lab: products, search phrases, comments...

The vulnerable web shop (:mod:`aegis.lab.target_app`) and the benign-traffic
simulator (:mod:`aegis.lab.benign`) share this module:

* the shop seeds its SQLite database with :func:`generate_products`;
* simulated customers search for things that exist in the catalogue, write
  reviews, fill checkout forms... with the texts defined here, so the lab
  traffic "makes sense" (a search for ``wireless headphones`` really returns
  wireless headphones).

Everything is generated from a seed with :class:`random.Random`, so two runs
with the same seed produce exactly the same shop. Reproducibility matters in a
study: the report can say "catalogue seed 0" and anybody can rebuild the very
same environment and dataset.

Hard negatives
--------------
In machine learning a *hard negative* is a negative example (here: a benign,
legitimate request) that superficially looks like a positive one (an attack):

* a search for ``men's shoes`` contains a quote, like most SQL injections;
* ``rock & roll vinyl`` contains ``&``, a shell metacharacter;
* a review ``I <3 it`` contains an angle bracket, like XSS payloads;
* ``select comfort mattress`` or ``union jack flag`` contain SQL keywords.

If the benign class of the training set only contained "clean" text, a model
could learn the shortcut *quote => attack* and would then flood the SOC with
false positives on real customers. Mixing realistic hard negatives into the
benign class forces the model to learn what actually makes a request
malicious (structure, context, behaviour), not just which characters appear.
"""
from __future__ import annotations

import math
import random
from dataclasses import dataclass

#: Default number of products in the shop (the task asks for 3000-5000).
N_PRODUCTS = 3000

# ---------------------------------------------------------------------------
# Product vocabulary (adjectives and nouns are per category so names stay
# plausible: no "Wireless Cookbook").
# ---------------------------------------------------------------------------
CATEGORY_CODES: dict[str, str] = {
    "Electronics": "ELE", "Home": "HOM", "Kitchen": "KIT", "Fashion": "FAS", "Sports": "SPO",
    "Books": "BOO", "Toys": "TOY", "Garden": "GAR", "Office": "OFF", "Music": "MUS", "Beauty": "BEA",
}

# Relative share of each category in the catalogue.
CATEGORY_WEIGHTS: dict[str, float] = {
    "Electronics": 1.6, "Home": 1.2, "Kitchen": 1.1, "Fashion": 1.4, "Sports": 1.0, "Books": 0.9,
    "Toys": 0.8, "Garden": 0.6, "Office": 0.8, "Music": 0.6, "Beauty": 0.7,
}

CATEGORY_PRICE_RANGE: dict[str, tuple[float, float]] = {
    "Electronics": (7, 349), "Home": (9, 249), "Kitchen": (5, 189), "Fashion": (6, 159), "Sports": (5, 299),
    "Books": (6, 59), "Toys": (6, 129), "Garden": (4, 149), "Office": (3, 399), "Music": (5, 499),
    "Beauty": (3, 89),
}

CATEGORY_ADJECTIVES: dict[str, list[str]] = {
    "Electronics": ["Wireless", "Bluetooth", "Smart", "Portable", "Compact", "Pro", "Ultra", "Noise-Cancelling",
                    "Fast-Charging", "Rugged", "Slim", "Gaming"],
    "Home": ["Cozy", "Modern", "Nordic", "Vintage", "Handmade", "Minimalist", "Rustic", "Soft", "Linen"],
    "Kitchen": ["Stainless", "Ceramic", "Non-Stick", "Cast Iron", "Bamboo", "Glass", "Professional", "Compact"],
    "Fashion": ["Men's", "Women's", "Kids'", "Slim-Fit", "Oversized", "Classic", "Organic Cotton", "Leather",
                "Vintage", "Summer", "Winter"],
    "Sports": ["Pro", "Lightweight", "Adjustable", "Foldable", "Outdoor", "Training", "Anti-Slip", "Heavy-Duty"],
    "Books": ["Illustrated", "Pocket", "Hardcover", "Annotated", "Beginner's", "Complete", "Collector's"],
    "Toys": ["Wooden", "Educational", "Kids'", "Classic", "Magnetic", "Giant", "Mini"],
    "Garden": ["Outdoor", "Ceramic", "Galvanized", "Self-Watering", "Solar", "Ergonomic"],
    "Office": ["Ergonomic", "Adjustable", "Minimalist", "Executive", "Recycled", "Magnetic"],
    "Music": ["Acoustic", "Electric", "Studio", "Vintage", "Portable", "Beginner"],
    "Beauty": ["Organic", "Natural", "Hydrating", "Travel-Size", "Unscented", "Argan"],
}

CATEGORY_NOUNS: dict[str, list[str]] = {
    "Electronics": ["Headphones", "Earbuds", "Speaker", "Power Bank", "Charger", "USB-C Cable", "HDMI Cable",
                    "Keyboard", "Mouse", "Webcam", "Router", "Smartwatch", "Phone Case", "Tablet Stand",
                    "Monitor Arm", "SSD Drive", "Memory Card"],
    "Home": ["Table Lamp", "Floor Lamp", "Throw Pillow", "Blanket", "Curtains", "Rug", "Wall Clock", "Vase",
             "Scented Candle", "Picture Frame", "Mirror", "Storage Basket", "Bed Sheets", "Duvet Cover"],
    "Kitchen": ["Coffee Mug", "French Press", "Chef's Knife", "Cutting Board", "Frying Pan", "Saucepan",
                "Teapot", "Water Bottle", "Lunch Box", "Blender", "Toaster", "Kettle", "Spice Rack",
                "Mixing Bowl Set", "Coffee Grinder"],
    "Fashion": ["T-Shirt", "Hoodie", "Jeans", "Sneakers", "Running Shoes", "Backpack", "Wallet", "Sunglasses",
                "Scarf", "Beanie", "Belt", "Earrings", "Necklace", "Rain Jacket", "Socks (5 Pack)"],
    "Sports": ["Yoga Mat", "Dumbbells", "Jump Rope", "Tennis Racket", "Football", "Basketball", "Bike Helmet",
               "Gym Bag", "Resistance Bands", "Camping Tent", "Sleeping Bag", "Hiking Poles", "Swim Goggles"],
    "Books": ["Cookbook", "Novel", "Travel Guide", "Programming Guide", "Notebook", "Planner", "Sketchbook",
              "Comic Book", "History Atlas", "Poetry Collection", "Photography Book"],
    "Toys": ["Puzzle", "Building Blocks", "Board Game", "Plush Bear", "RC Car", "Kite", "Doll House", "Art Set",
             "Train Set", "Science Kit"],
    "Garden": ["Garden Hose", "Plant Pot", "Pruning Shears", "Bird Feeder", "Watering Can", "Seed Kit",
               "Garden Gloves", "String Lights", "Compost Bin"],
    "Office": ["Desk Organizer", "Office Chair", "Whiteboard", "Stapler", "Fountain Pen", "Paper Shredder",
               "Monitor Stand", "Desk Mat", "Label Maker", "File Cabinet"],
    "Music": ["Vinyl Record", "Guitar Strings", "Ukulele", "Drum Sticks", "Microphone", "Headphone Amp",
              "Keyboard Stand", "Guitar Pick Set", "Metronome"],
    "Beauty": ["Face Cream", "Shampoo", "Hair Dryer", "Lip Balm", "Perfume", "Beard Oil", "Hand Soap",
               "Body Lotion", "Makeup Brush Set"],
}

CATEGORY_FEATURES: dict[str, list[str]] = {
    "Electronics": ["Up to 30 hours of battery life.", "USB-C fast charging in 90 minutes.",
                    "Bluetooth 5.3 for a stable connection.", "Works with Windows, macOS, Android and iOS.",
                    "Firmware updates over USB."],
    "Home": ["Machine washable cover.", "Fits any modern interior.", "Made from recycled materials.",
             "Warm light, energy-saving LED included."],
    "Kitchen": ["Dishwasher safe.", "Suitable for all hobs, including induction.", "BPA-free materials.",
                "Keeps drinks hot for 12 hours."],
    "Fashion": ["Available in sizes XS to XXL.", "Breathable organic cotton.", "Free returns within 30 days.",
                "Water-repellent fabric."],
    "Sports": ["Non-slip surface.", "Lightweight and easy to carry.", "Tested by professional coaches.",
               "Includes a carry bag."],
    "Books": ["Paperback, 320 pages.", "Includes exercises and solutions.", "Second edition, revised.",
              "Beautiful colour illustrations."],
    "Toys": ["For ages 3 and up.", "Non-toxic paints.", "Develops creativity and fine motor skills.",
             "Batteries not included."],
    "Garden": ["UV and frost resistant.", "Rust-proof finish.", "Easy to assemble.", "Solar powered, no wiring."],
    "Office": ["Ergonomic design for long days.", "Height adjustable.", "Refillable.", "Fits most desks."],
    "Music": ["Tuned and set up by our technicians.", "Includes a soft case.", "Great for beginners.",
              "Studio-grade sound."],
    "Beauty": ["Dermatologically tested.", "Vegan formula.", "Suitable for sensitive skin.", "Travel friendly."],
}

GENERIC_FEATURES = [
    "Ships within 24 hours.", "2-year warranty.", "Rated 4+ stars by our customers.",
    "Free delivery from 50 EUR.", "Customer favourite.", "Limited stock.",
]

COLORS = ["Black", "White", "Navy", "Grey", "Red", "Olive", "Sand", "Blue", "Pink", "Green"]

# "" appears several times so that most names have no suffix.
VARIANTS = ["", "", "", "", "", "Black", "White", "Navy", "Grey", "Red", "Olive", "Sand", "Mini", "XL",
            "2.0", "Lite", "Max", "Plus", "(Pack of 2)", "(Pack of 3)", "- Limited Edition"]

# Fictional brands. Some contain an apostrophe or an ampersand on purpose (hard negatives).
BRANDS = [
    "Acme", "Nordwind", "Solaris", "Kestrel", "Bluefin", "Atlas", "Orchid", "Vertex", "Pinecrest", "Lumio",
    "Tidewater", "Copperleaf", "Zenith", "Brightway", "Ironwood", "Maple & Co", "Hearth & Home", "O'Malley",
    "Sahara", "Medina", "Carthage", "Djerba", "Polaris", "Nimbus", "Kairos", "Saltwater", "Juniper",
]

# Products whose names look like attack material (SQL keywords, quotes, &, <, >, #, %, ':').
# (name, brand, category) - placed at fixed, spread-out positions of the catalogue.
SPECIAL_PRODUCTS: list[tuple[str, str, str]] = [
    ("Select Comfort Mattress Topper", "Hearth & Home", "Home"),
    ("Union Jack Flag", "Brightway", "Home"),
    ("Silver Drop Earrings", "Orchid", "Fashion"),
    ("Drop Leaf Table", "Ironwood", "Home"),
    ("Modern Table Lamp", "Lumio", "Home"),
    ("Firmware Update Cable", "Vertex", "Electronics"),
    ("Null Modem Cable", "Vertex", "Electronics"),
    ("AT&T Compatible Phone Charger", "Brightway", "Electronics"),
    ("USB-C <-> HDMI Adapter", "Vertex", "Electronics"),
    ("C++ Primer (5th Edition)", "O'Malley", "Books"),
    ("JavaScript: The Good Parts", "O'Malley", "Books"),
    ("SQL Pocket Guide", "O'Malley", "Books"),
    ("#1 Bestseller Mystery Novel", "Juniper", "Books"),
    ("Rock & Roll Vinyl Box Set", "Saltwater", "Music"),
    ("50% Recycled Paper Notebook", "Copperleaf", "Office"),
    ("Insert Coin Arcade Piggy Bank", "Acme", "Toys"),
    ("Kid's Toy Kitchen Set", "Acme", "Toys"),
    ("Black & White Chess Set", "Kairos", "Toys"),
    ("Script Writing Notebook", "Copperleaf", "Office"),
    ("Medical Alert ID Bracelet", "Orchid", "Fashion"),
]

CATEGORIES: list[str] = list(CATEGORY_NOUNS)


@dataclass(frozen=True)
class Product:
    """One row of the ``products`` table of the shop."""

    id: int
    sku: str
    name: str
    brand: str
    category: str
    price: float
    stock: int
    rating: float
    description: str


def _price(rng: random.Random, category: str) -> float:
    """Log-uniform price inside the category range (many cheap items, few expensive ones)."""
    lo, hi = CATEGORY_PRICE_RANGE[category]
    value = math.exp(rng.uniform(math.log(lo), math.log(hi)))
    cents = rng.choice((0.99, 0.99, 0.49, 0.95, 0.0))
    return round(max(1.0, math.floor(value) + cents), 2)


def generate_products(seed: int = 0, n: int = N_PRODUCTS) -> list[Product]:
    """Deterministic product catalogue: same ``seed`` and ``n`` -> exactly the same products.

    Names combine a category adjective, a noun and an optional variant
    ("Wireless Headphones Pro"); every (brand, name) pair is unique. The
    :data:`SPECIAL_PRODUCTS` (hard-negative names) are spread over the catalogue.
    """
    if n < 1:
        raise ValueError("n must be >= 1")
    rng = random.Random(f"aegis-shop-catalog:{seed}")
    specials = SPECIAL_PRODUCTS if n >= 4 * len(SPECIAL_PRODUCTS) else []
    step = n // (len(specials) + 1) if specials else 0
    special_at = {step * (i + 1): sp for i, sp in enumerate(specials)}
    seen: set[tuple[str, str]] = {(brand, name) for name, brand, _ in specials}
    categories = list(CATEGORY_WEIGHTS)
    weights = [CATEGORY_WEIGHTS[c] for c in categories]

    products: list[Product] = []
    for pid in range(1, n + 1):
        if pid in special_at:
            name, brand, category = special_at[pid]
        else:
            while True:   # the vocabulary allows ~500k combinations: this ends after a few tries
                category = rng.choices(categories, weights)[0]
                name = f"{rng.choice(CATEGORY_ADJECTIVES[category])} {rng.choice(CATEGORY_NOUNS[category])}"
                variant = rng.choice(VARIANTS)
                if variant:
                    name = f"{name} {variant}"
                brand = rng.choice(BRANDS)
                if (brand, name) not in seen:
                    break
            seen.add((brand, name))
        features = rng.sample(CATEGORY_FEATURES[category], 2)
        description = f"{name} by {brand}. {features[0]} {features[1]} {rng.choice(GENERIC_FEATURES)}"
        products.append(Product(
            id=pid,
            sku=f"{CATEGORY_CODES[category]}-{pid:05d}",
            name=name,
            brand=brand,
            category=category,
            price=_price(rng, category),
            stock=0 if rng.random() < 0.05 else rng.randint(1, 250),
            rating=round(rng.uniform(2.6, 5.0), 1),
            description=description,
        ))
    return products


# ---------------------------------------------------------------------------
# Search phrases typed by benign customers
# ---------------------------------------------------------------------------
NATURAL_SEARCH_TEMPLATES = [
    "{noun}", "{noun}", "{noun}", "{adj} {noun}", "{adj} {noun}", "{brand} {noun}", "{color} {noun}",
    "cheap {noun}", "best {noun}", "{noun} for kids", "{noun} gift", "{noun} under {n} euros", "{brand}",
    "{category}", "{noun} sale", "new {noun}", "{noun} reviews", "{adj} {noun} {color}",
]

#: Benign searches that look like attacks (quotes, SQL words, special characters...).
HARD_NEGATIVE_SEARCHES = [
    # apostrophes / quotes (would break a naive SQL string concatenation)
    "men's shoes", "women's watch", "kid's toys", "kids' toys", "O'Reilly book", "o'malley", "chef's knife",
    "beginner's guide", "collector's edition", "valentine's day gift", "mother's day gift", "don't know what to buy",
    '"noise cancelling" headphones', '"yoga mat"', "'retro' lamp", '12" vinyl', "6' ladder",
    # SQL-looking words in natural phrases
    "select comfort mattress", "union jack flag", "drop earrings", "drop leaf table", "table lamp",
    "update firmware cable", "order by price", "black or white", "insert coin bank", "null modem cable",
    "where to buy a yoga mat", "from 10 to 50 euros", "delete key keyboard", "having fun board game",
    "select button controller", "1 or 2 player board game", "union station poster", "group gift ideas",
    # special characters
    "C++ primer", "c# programming book", "50% off", "AT&T charger", "USB-C <-> HDMI", "rock & roll vinyl",
    "#1 bestseller", "hearth & home", "maple & co", "3/4 inch drill bit", "1/2 price", "100% cotton t-shirt",
    "size: 42", "phone case (black)", "[new] arrivals", "{gift} ideas", "$20 gift card", "tom & jerry",
    "5 * 5 puzzle", "a+ quality", "-- clearance --", "~ sale ~", "javascript: the good parts",
    "<3 valentine gift", "pink!!!", "a < b > c notebook", "medical alert bracelet", "script writing notebook",
]

LONG_SEARCHES = [
    "I am looking for a waterproof jacket for hiking in the rain",
    "what are the best wireless headphones for running under 100 euros",
    "gift for my dad who likes cooking and gardening",
    "do you have the blue backpack in stock again?",
    "cheap but good office chair for long hours at home",
    "something to keep coffee hot during a long train trip",
    "les meilleurs écouteurs sans fil pas chers",
    "cadeau pour un enfant de 6 ans qui aime la science",
    "a lamp that does not hurt my eyes when reading at night",
    "board game for 4 players that is not too long",
]

TYPO_SEARCHES = [
    "wirless hedphones", "cofee mug", "yoga matt", "blutooth speeker", "runing shoes", "keybaord", "labtop stand",
    "t shrt", "backapck", "headphnes", "smatwatch", "frying pna", "umbrela", "chager usb c",
]

#: Safe, letters-only searches linked from the home page ("popular searches").
POPULAR_SEARCHES = [
    "wireless headphones", "coffee mug", "yoga mat", "backpack", "table lamp", "running shoes", "board game",
    "fountain pen",
]

_KEYBOARD_NEIGHBOURS = {
    "a": "qsz", "b": "vgn", "c": "xdv", "d": "sfe", "e": "wrd", "f": "dgr", "g": "fht", "h": "gjy", "i": "uok",
    "j": "hku", "k": "jli", "l": "ko", "m": "nj", "n": "bmh", "o": "ipl", "p": "o", "q": "wa", "r": "etf",
    "s": "adw", "t": "ryg", "u": "yij", "v": "cbf", "w": "qes", "x": "zcs", "y": "tuh", "z": "xa",
}


def make_typo(text: str, rng: random.Random) -> str:
    """Introduce one realistic typing mistake (swap, drop, double or neighbour key)."""
    positions = [i for i, c in enumerate(text) if c.isalpha()]
    if len(positions) < 2:
        return text
    i = rng.choice(positions[:-1])
    kind = rng.randrange(4)
    if kind == 0 and i + 1 < len(text):                       # swapped letters
        return text[:i] + text[i + 1] + text[i] + text[i + 2:]
    if kind == 1:                                             # missing letter
        return text[:i] + text[i + 1:]
    if kind == 2:                                             # doubled letter
        return text[:i] + text[i] + text[i:]
    neighbours = _KEYBOARD_NEIGHBOURS.get(text[i].lower())    # neighbour key
    if not neighbours:
        return text[:i] + text[i + 1:]
    return text[:i] + rng.choice(neighbours) + text[i + 1:]


def natural_search(rng: random.Random) -> str:
    """A plain product search built from the catalogue vocabulary ("wireless headphones")."""
    category = rng.choice(CATEGORIES)
    return rng.choice(NATURAL_SEARCH_TEMPLATES).format(
        noun=rng.choice(CATEGORY_NOUNS[category]).lower(),
        adj=rng.choice(CATEGORY_ADJECTIVES[category]).lower(),
        brand=rng.choice(BRANDS).lower(),
        category=category.lower(),
        color=rng.choice(COLORS).lower(),
        n=rng.choice((20, 30, 50, 100)),
    )


def search_phrase(rng: random.Random, hard_negative_rate: float = 0.35) -> str:
    """What a benign customer types in the search box.

    ``hard_negative_rate`` of the phrases come from :data:`HARD_NEGATIVE_SEARCHES`;
    the rest are natural phrases, long sentences and typos. Real logs contain
    fewer special characters, but over-representing them in the *benign* class
    is what teaches the model not to raise an alert on every apostrophe.
    """
    if rng.random() < hard_negative_rate:
        text = rng.choice(HARD_NEGATIVE_SEARCHES)
    else:
        r = rng.random()
        if r < 0.10:
            text = rng.choice(LONG_SEARCHES)
        elif r < 0.17:
            text = rng.choice(TYPO_SEARCHES)
        elif r < 0.27:
            text = make_typo(natural_search(rng), rng)
        else:
            text = natural_search(rng)
    style = rng.random()
    if style < 0.08:
        text = text.title()
    elif style < 0.11:
        text = text.upper()
    return text


_REFINEMENTS = ["black", "white", "cheap", "for kids", "2.0", "xl", "under 50", "sale", "pro", "waterproof",
                "men's", "women's", "set", "gift", "& case", "(new)", "size 42", "or similar", "best rated"]


def refine_search(previous: str, rng: random.Random) -> str:
    """Next query of a search session: the previous one refined, or a new idea."""
    r = rng.random()
    if r < 0.45:
        return f"{previous} {rng.choice(_REFINEMENTS)}".strip()
    if r < 0.6:
        words = previous.split()
        return " ".join(words[:-1]) if len(words) > 1 else natural_search(rng)   # too specific: shorten
    return search_phrase(rng)


# ---------------------------------------------------------------------------
# Reviews / comments
# ---------------------------------------------------------------------------
PLAIN_COMMENTS = [
    "Great product, arrived quickly.", "Works as described, would buy again.",
    "The battery lasts about two days with normal use.", "Customer service answered my question within an hour.",
    "Good value for the price.", "A bit smaller than I expected but the quality is good.",
    "Second one I buy, my sister loved the first.", "Delivery took a week, product is fine.",
    "Exactly like the pictures.", "Very comfortable, I wear them every day.",
    "The colour is slightly darker than on the website.", "Easy to install, took five minutes.",
    "My kids play with it every evening.", "Solid build quality, feels premium.",
    "Not bad, but the instructions could be clearer.", "Perfect gift for my father.",
    "Returned it because the size was wrong, refund was fast.", "Does the job. Nothing more, nothing less.",
    "Packaging was damaged but the item was intact.", "I use it at the office and at home.",
    "Quiet and efficient.", "Would be five stars with a longer cable.", "Highly recommended for beginners.",
    "Bought it during the sales, very happy.", "The app works fine with it on Android.",
]

#: Benign reviews with harmless markup or attack-looking characters.
HARD_NEGATIVE_COMMENTS = [
    "<b>Highly</b> recommended!", "<i>Exactly</i> what I needed.", "I <3 it", "I <3 this shop",
    "a < b > c - the size chart is confusing", "Size 42 < 43, so order one size up.",
    'print("hi") works on the board, great for learning Python', "if (price < 20) { buy(); } // haha",
    "Use code SAVE10 -- it still works", "Rating: 5/5 -- would buy again", "Price was $19.99 & shipping was free",
    "Don't buy the 'XL' version, it's huge", "My kid's favourite toy", "50% off during the sales, nice",
    "See https://example.org/reviews?id=42&lang=en for my full review", "Works with C++ and C# projects",
    'Size: 10" x 12", fits my desk', "Got an alert (low battery) after two days", "Rock & roll!!! Love the sound",
    "The drop earrings are lovely, my wife's favourite", "union jack flag looks great on the wall",
    "Order by Friday to get it before the weekend", "Black or white? I took black.",
    "Select comfort mattress topper = best sleep in years", "Tom & Jerry approved :-)",
    "Not sure if it's 100% cotton... feels like 80%", "#1 purchase of the year", "Works great; no complaints",
    "<u>Warning</u>: it's heavier than it looks", "Got it for 25€ - bargain", "x2 bought, 1 for me & 1 for my mum",
    "<strong>Fast</strong> delivery, well packed", "Battery: 4/5, Sound: 5/5, Price: 3/5",
    "It's O'Malley quality, as usual", "Took 2 days (Tunis -> Sfax)", "C'est top, je recommande !",
    # natural sentences full of SQL keywords
    "Can I order by phone or only online?", "Is it available in black or white?",
    "Where do I select the size? I can't find it", "Update: still working after 6 months",
    "Please delete my previous review, the problem was the cable", "From 1 to 10: a solid 9",
    "Table, lamp and chair arrived together, well done", "Drop shipping took 10 days but OK",
    "Having it for a year now, no issue", "Select the 'L' size if you're between two sizes",
    "Union Jack flag + drop earrings = my daughter's birthday sorted", "Null problems so far, 5 stars",
    # harmless formatting, arrows, multi-line text typed in the textarea (CRLF)
    "<b>Pros:</b> light and cheap. <b>Cons:</b> the cable is short.",
    "<i>Update</i>: customer service sent a replacement <b>for free</b>!", "<p>Very nice product</p>",
    "<em>Love</em> the colour", "Pros: light\r\nCons: short cable\r\nVerdict: buy it",
    "Delivery -> 2 days, quality => excellent", "Me <-- very happy customer", "Rating: <5/5> lol",
    "Ordered on Monday,\r\nreceived on Wednesday.\r\nThanks!", "Please confirm (by email) the delivery date",
    "Contact me at sam.b@example.org if you want photos", "Battery < 1 day? No: > 3 days for me",
]

MULTILINGUAL_COMMENTS = [
    "Très bon produit, livraison rapide 👍", "Produit conforme à la description.", "Merci beaucoup, je recommande !",
    "Qualité/prix imbattable.", "Ya3tik essa7a, very good quality", "Barcha behi, merci AEGIS Shop",
    "Muy buena calidad, llegó en dos días.", "Sehr gutes Produkt, schnelle Lieferung.", "Ottimo prodotto 👌",
    "منتج ممتاز، شكراً", "Super produit ❤️", "Parfait pour l'été ☀️",
]

PRODUCT_COMMENT_TEMPLATES = [
    "The {noun} from {brand} is great.", "Bought the {adj} {noun}, very happy with it.",
    "My {noun} broke after a month, but support replaced it.", "Is the {noun} available in {color}?",
    "Compared to my old {noun}, this one is much better.", "The {color} {noun} looks even better in real life.",
]

EMOJI_SUFFIXES = [" 👍", " 😍", " ❤️", " 🙂", " 🔥", " 👌", " :)", " :-)", " ;)", " xD", " <3", " !!!"]

COMMENT_AUTHORS = [
    "Sam", "Lina B.", "Mohamed K.", "J. O'Neil", "Anne-Marie", "Zoë", "Karim_92", "techguy", "Mme Dupont",
    "Sarra & Youssef", "Nour", "Paul D.", "Ines", "Big Fan", "Omar (Sfax)", "Claire", "D'Arcy", "Yasmine",
    "anonymous", "R. Ben Ali",
]

#: Comments present when the shop starts: (author, text, created_at).
INITIAL_COMMENTS: list[tuple[str, str, str]] = [
    ("Lina B.", "Great product, arrived quickly.", "2026-11-02 09:14:00"),
    ("Mohamed K.", "The battery lasts about two days with normal use.", "2026-11-03 18:40:00"),
    ("J. O'Neil", "<b>Highly</b> recommended!", "2026-11-05 12:02:00"),
    ("Zoë", "Très bon produit, livraison rapide 👍", "2026-11-08 20:31:00"),
    ("techguy", "Works with C++ and C# projects", "2026-11-12 07:55:00"),
    ("Claire", "Don't buy the 'XL' version, it's huge", "2026-11-19 15:20:00"),
    ("Sarra & Youssef", "I <3 this shop", "2026-11-27 10:05:00"),
    ("Omar (Sfax)", "Took 2 days (Tunis -> Sfax)", "2026-12-01 16:45:00"),
]


def product_comment(rng: random.Random) -> str:
    """A review that mentions a product of the catalogue."""
    category = rng.choice(CATEGORIES)
    return rng.choice(PRODUCT_COMMENT_TEMPLATES).format(
        noun=rng.choice(CATEGORY_NOUNS[category]).lower(),
        adj=rng.choice(CATEGORY_ADJECTIVES[category]).lower(),
        brand=rng.choice(BRANDS),
        color=rng.choice(COLORS).lower(),
    )


def comment_text(rng: random.Random, hard_negative_rate: float = 0.4) -> str:
    """A benign review, sometimes with harmless markup, emojis or special characters."""
    r = rng.random()
    if r < hard_negative_rate:
        text = rng.choice(HARD_NEGATIVE_COMMENTS)
    elif r < hard_negative_rate + 0.12:
        text = rng.choice(MULTILINGUAL_COMMENTS)
    elif r < hard_negative_rate + 0.35:
        text = product_comment(rng)
    else:
        text = rng.choice(PLAIN_COMMENTS)
    if rng.random() < 0.15:
        text += rng.choice(EMOJI_SUFFIXES)
    return text


# ---------------------------------------------------------------------------
# Forms: checkout, contact
# ---------------------------------------------------------------------------
#: Fictional customers used in checkout forms (addresses with apostrophes, accents, commas...).
FAKE_CUSTOMERS: list[dict[str, str]] = [
    {"name": "Sami Trabelsi", "address": "12 rue de l'Église", "city": "Tunis", "zip": "1001", "country": "TN"},
    {"name": "Claire Dubois", "address": "8, avenue des Champs-Élysées, apt. 4", "city": "Paris", "zip": "75008",
     "country": "FR"},
    {"name": "Youssef Haddad", "address": "Avenue Habib Bourguiba 45", "city": "Sousse", "zip": "4000",
     "country": "TN"},
    {"name": "Marie O'Connor", "address": "221B Baker Street", "city": "London", "zip": "NW1 6XE", "country": "GB"},
    {"name": "Nadia Ben Amor", "address": "Résidence Les Jasmins, bloc B - 2e étage", "city": "Sfax",
     "zip": "3000", "country": "TN"},
    {"name": "Lucas Martin", "address": "3 place Bellecour", "city": "Lyon", "zip": "69002", "country": "FR"},
    {"name": "Amira Gharbi", "address": "Rue d'Alger n°7", "city": "Bizerte", "zip": "7000", "country": "TN"},
    {"name": "Jean-Pierre Lefèvre", "address": "15 chemin du Lac (portail vert)", "city": "Annecy",
     "zip": "74000", "country": "FR"},
    {"name": "Hiba Jaziri", "address": "Cité El Khadra, imm. 12 #3", "city": "Tunis", "zip": "1003",
     "country": "TN"},
    {"name": "Tom Becker", "address": "Hauptstraße 5 & 7", "city": "Berlin", "zip": "10115", "country": "DE"},
    {"name": "Leila Mansour", "address": "Route de l'Aéroport km 4", "city": "Monastir", "zip": "5000",
     "country": "TN"},
    {"name": "Émile Roy", "address": "1200 rue Sainte-Catherine O.", "city": "Montréal", "zip": "H3B 1K9",
     "country": "CA"},
]

ORDER_NOTES = [
    "", "", "", "Please leave the parcel with the neighbour", "Call me before delivery", "Gift wrap please :)",
    "2nd floor, no elevator", "Deliver after 6 pm", "It's a gift - no invoice in the box please",
    "Code d'accès : 1234B", "Ring twice", "Leave at the door & send a photo",
]

CONTACT_MESSAGES: list[tuple[str, str]] = [
    ("Order status", "Hello, where is my order? I ordered three days ago. Thanks"),
    ("Return", "Can I return the 'XL' hoodie? It's too big."),
    ("Question about a product", "Is the wireless speaker waterproof (IPX7)?"),
    ("Invoice", "Could you send me an invoice for order #1042 please?"),
    ("Partnership", "Hi! We're a small shop in Sfax & would like to resell your products."),
    ("Delivery", "Do you deliver to Djerba? If so, how long does it take?"),
    ("Bug on the website", "The search returns an error when I type an apostrophe, e.g. men's shoes."),
    ("Bonjour", "Bonjour, est-ce que le produit est disponible en noir ? Merci d'avance."),
    ("Gift card", "Can I use a $20 gift card together with a discount code?"),
    ("Account", "I forgot my password, how can I reset it?"),
    ("Delivery date", "Can you confirm (by email) that it ships to Djerba before the 24th?"),
    ("Wrong size", "Hello,\r\nI received the 'M' instead of the 'L' (order #1187).\r\nCan you exchange it?\r\nThanks"),
]

#: Files of the public download area (see the virtual file system of the shop).
DOWNLOADABLE_FILES = [
    "catalog.txt", "terms.txt", "price-list.csv", "shipping.txt", "manuals/quick-start-guide.txt",
    "manuals/warranty.txt", "manuals/router-x200.txt",
]

#: Hosts a legitimate staff member checks with the network diagnostics page.
PING_HOSTS = [
    "127.0.0.1", "localhost", "aegis-shop.lab", "db.aegis-shop.lab", "mail.aegis-shop.lab", "10.0.2.2",
    "8.8.8.8", "1.1.1.1", "example.org", "api.example.com",
]

#: Out-of-date URLs that a crawler or an old bookmark still requests (benign 404s).
STALE_PATHS = [
    "/promo/summer-sale-2025", "/blog/2025/11/new-arrivals", "/catalog-2024.pdf", "/product/12",
    "/category/kitchen", "/old-shop/index.html", "/images/banner-2024.jpg", "/gift-cards", "/newsletter",
    "/products/winter-collection", "/faq", "/careers",
]

ACCEPT_LANGUAGES = [
    "fr-FR,fr;q=0.9,en-US;q=0.8,en;q=0.7", "en-US,en;q=0.9", "en-GB,en;q=0.9", "ar-TN,ar;q=0.9,fr;q=0.8,en;q=0.7",
    "fr-TN,fr;q=0.9,ar;q=0.8,en;q=0.6", "de-DE,de;q=0.9,en;q=0.8", "es-ES,es;q=0.9,en;q=0.7", "fr-CA,fr;q=0.9,en;q=0.8",
]
