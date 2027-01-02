package types
open class Animal
class Cat: Animal()
class Dog: Animal()
interface Source<out T> { fun tag(): Int }
interface Sink<in T> { fun tag(): Int }
class Cats: Source<Cat> { override fun tag()=1 }
class Dogs: Source<Dog> { override fun tag()=2 }
class Text: Source<String> { override fun tag()=3 }
class All: Sink<Animal> { override fun tag()=4 }
class JustCats: Sink<Cat> { override fun tag()=5 }
class JustDogs: Sink<Dog> { override fun tag()=6 }
fun animals(s: Source<Animal>)=s.tag()
fun cats(s: Sink<Cat>)=s.tag()
fun any(s: Source<*>)=s.tag()
fun main(){ animals(Cats()); cats(All()); any(Text()); producer(DogBox()); consumer(AnimalBox()); star(CatBox()) }
interface Box<T> { fun id(): Int }
class AnimalBox: Box<Animal> { override fun id()=7 }
class CatBox: Box<Cat> { override fun id()=8 }
class DogBox: Box<Dog> { override fun id()=9 }
fun producer(x: Box<out Animal>) = x.id()
fun consumer(x: Box<in Cat>) = x.id()
fun star(x: Box<*>) = x.id()
