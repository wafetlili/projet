<?php

namespace App\Controller;

use App\Entity\User;
use App\Repository\UserRepository;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Authentication\AuthenticationUtils;

class SecurityController extends AbstractController
{
    /**
     * Gère l'affichage du formulaire de connexion et les erreurs d'authentification.
     */
    #[Route(path: '/login', name: 'app_login')]
    public function login(AuthenticationUtils $authenticationUtils): Response
    {
        // Si l'utilisateur est déjà connecté, on le redirige
        if ($this->getUser()) {
            return $this->redirectToRoute('app_home'); // Assurez-vous d'avoir une route 'app_home'
        }

        // Récupère l'erreur de connexion s'il y en a une
        $error = $authenticationUtils->getLastAuthenticationError();

        // Dernier nom d'utilisateur saisi par l'utilisateur
        $lastUsername = $authenticationUtils->getLastUsername();

        return $this->render('security/login.html.twig', [
            'last_username' => $lastUsername,
            'error' => $error,
        ]);
    }

    /**
     * Gère la déconnexion. Cette route doit être configurée dans security.yaml.
     */
    #[Route(path: '/logout', name: 'app_logout')]
    public function logout(): void
    {
        // Cette méthode ne doit jamais être atteinte.
        // Elle est interceptée par le pare-feu de Symfony Security.
        throw new \Exception('This method can be blank - it will be intercepted by the logout key on your firewall.');
    }

    /**
     * Gère l'inscription des utilisateurs.
     */
    #[Route('/register', name: 'app_register')]
    public function register(
        Request $request,
        EntityManagerInterface $em,
        UserPasswordHasherInterface $passwordHasher,
        UserRepository $userRepository
    ): Response {
        // Rediriger si l'utilisateur est déjà connecté
        if ($this->getUser()) {
            return $this->redirectToRoute('app_home');
        }

        if ($request->isMethod('POST')) {
            $email = trim($request->request->get('email'));
            $username = trim($request->request->get('username'));
            $password = $request->request->get('password');

            // 1. Vérifications de base (si les champs sont vides)
            if (!$email || !$username || !$password) {
                $this->addFlash('error', 'Veuillez remplir tous les champs obligatoires.');
                return $this->redirectToRoute('app_register');
            }

            // 2. Email unique
            if ($userRepository->findOneBy(['email' => $email])) {
                $this->addFlash('error', 'Cette adresse email est déjà utilisée.');
                return $this->redirectToRoute('app_register');
            }

            // 3. Username unique
            if ($userRepository->findOneBy(['username' => $username])) {
                $this->addFlash('error', 'Ce nom d’utilisateur est déjà utilisé.');
                return $this->redirectToRoute('app_register');
            }

            // 4. Mot de passe sécurisé (cette vérification est redondante si la validation front-end est bonne)
            if (!preg_match('/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[\W]).{8,}$/', $password)) {
                $this->addFlash('error', 'Le mot de passe ne respecte pas les critères de sécurité.');
                return $this->redirectToRoute('app_register');
            }

            // 5. Création et enregistrement de l'utilisateur
            $user = new User();
            $user->setEmail($email)
                ->setUsername($username);

            // Définir le mot de passe hashé
            $hashedPassword = $passwordHasher->hashPassword($user, $password);
            $user->setPassword($hashedPassword);

            // Définir le rôle par défaut
            $user->setRoles(['ROLE_USER']);

            $em->persist($user);
            $em->flush();

            // Message de succès et redirection vers la connexion
            $this->addFlash('success', 'Votre compte a été créé avec succès ! Veuillez vous connecter.');
            return $this->redirectToRoute('app_login');
        }

        return $this->render('security/register.html.twig');
    }

    /**
     * Point de terminaison AJAX pour vérifier l'unicité de l'email.
     */
    #[Route('/register/check-email', name: 'app_check_email', methods: ['GET'])]
    public function checkEmail(Request $request, UserRepository $userRepository): JsonResponse
    {
        $email = $request->query->get('email');
        // Vérifie si un utilisateur avec cet email existe
        $exists = $userRepository->findOneBy(['email' => $email]) !== null;

        // Retourne une réponse JSON
        return new JsonResponse(['exists' => $exists]);
    }

    /**
     * Point de terminaison AJAX pour vérifier l'unicité du nom d'utilisateur.
     */
    #[Route('/register/check-username', name: 'app_check_username', methods: ['GET'])]
    public function checkUsername(Request $request, UserRepository $userRepository): JsonResponse
    {
        $username = $request->query->get('username');
        // Vérifie si un utilisateur avec ce nom d'utilisateur existe
        $exists = $userRepository->findOneBy(['username' => $username]) !== null;

        // Retourne une réponse JSON
        return new JsonResponse(['exists' => $exists]);
    }
}
